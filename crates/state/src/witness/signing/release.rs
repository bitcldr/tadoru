//! The end of a hold with the zone still signed, which a person asked for: one transaction.

use rusqlite::params;
use tadoru_core::{CommandId, UnixSeconds};

use super::serve::{moves, refused};
use super::{
    Cleanup, DecisionEnd, DecisionHead, DecisionKind, DecisionResult, Permission, SignedFact,
    SignedServe, SigningBasis, SigningHold, SigningTarget, StoredTarget, TargetRow, TargetState,
    decide, read, rollovers,
};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, WitnessRow, hex, stored};

/// The key file with which an apex is served signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedKey {
    /// The apex is not served signed.
    NotServed,
    /// Only an archive says that the apex was served signed. A release takes it as another key file
    /// than that of its version, also with no hold, because no other write gives the apex a key again.
    NoKey,
    /// This node last signed the apex with the key file of this identity.
    Is([u8; 32]),
}

impl ServedKey {
    fn of(found: Option<Option<[u8; 32]>>) -> Self {
        match found {
            None => Self::NotServed,
            Some(None) => Self::NoKey,
            Some(Some(key)) => Self::Is(key),
        }
    }
}

/// The end of the hold of an apex, or of the wait for its old key file, with the signed version that
/// it serves from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRelease<'a> {
    pub serve: SignedServe,
    /// The digest of the source of the version.
    pub source: [u8; 32],
    /// The hold and the key file that the person saw.
    pub hold: Option<SigningHold>,
    pub served_key: ServedKey,
    pub command: &'a CommandId,
    /// The id of the audit row of the override.
    pub audit: [u8; 16],
}

impl SerialWitness {
    /// Serve the version of `release` and end the hold of its apex, at `now`, in one transaction:
    /// the row moves where the version is not the one of the row, "served signed" gets the key file
    /// of the version, the hold goes, and so do the waits of the apex and the end of its first DS wait
    /// where that key file changes.
    /// The same transaction writes the receipt, a decision of the kind [`DecisionKind::Release`]
    /// that is ended as applied. It gives the row as it stands after the write.
    ///
    /// No other write ends a hold with the zone still signed. The caller holds the audit row of the
    /// person who asked for it. The rule for the pointer is that of [`SerialWitness::serve_signed`].
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, or where the version was judged
    /// in another revision. [`StoreError::SignedServeRefused`] while the facts of the signing are
    /// lost, for another hold or another key file than those of `release`, for an apex with nothing
    /// to end, for one that a decision owes, for a command that the store holds, and for a row that
    /// is neither the base nor the value of the version or that does not allow the serve.
    /// [`StoreError::SigningFull`] and [`StoreError::WitnessFull`] past a limit. Each writes nothing.
    pub fn release(
        &self,
        release: &SigningRelease<'_>,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<WitnessRow, StoreError> {
        self.release_while(release, &|| true, basis, now)
    }

    /// [`Self::release`] where what the caller judged apart from the store has to stand, such as the
    /// age of its look. `is_good` runs in the transaction, so no wait for the turn of this write comes
    /// after it. It calls nothing of this store.
    ///
    /// # Errors
    ///
    /// Those of [`Self::release`], and [`StoreError::SigningStale`] where `is_good` says no. Each
    /// writes nothing.
    pub fn release_while(
        &self,
        release: &SigningRelease<'_>,
        is_good: &dyn Fn() -> bool,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<WitnessRow, StoreError> {
        let serve = &release.serve;
        let apex = serve.apex.as_slice();
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            if !is_good() {
                return Err(StoreError::SigningStale {
                    what: "look at the servers",
                });
            }
            if serve.judged_in != basis.active {
                return Err(decide::REVISION);
            }
            let key_before = ServedKey::of(read::served_signed_with(transaction, apex)?);
            let is_there = read::head(transaction, release.command)?.is_some();
            let nothing_to_end = release.hold.is_none()
                && [ServedKey::NotServed, ServedKey::Is(serve.key)].contains(&key_before);
            let problem = if basis.lost.is_some() {
                "the facts of the signing are lost, and a start holds each zone first"
            } else if read::hold(transaction, apex)? != release.hold {
                "the hold of the apex is not the one that the person saw"
            } else if key_before != release.served_key {
                "the key file of the apex is not the one that the person saw"
            } else if nothing_to_end {
                "the apex is not held, and it waits for no other key file"
            } else if decide::is_owed(transaction, apex)? {
                "an open decision owes the apex"
            } else if is_there {
                "the store holds a decision of this command already"
            } else {
                ""
            };
            if !problem.is_empty() {
                return Err(refused(apex, problem));
            }
            moves(transaction, serve, decide::history_lost(transaction)?, now)?;
            let is_other = key_before != ServedKey::Is(serve.key);
            if is_other {
                // It is about the key file from before.
                rollovers::step_ended(transaction, apex)?;
            }
            let ends = [
                (
                    release.hold.is_some(),
                    "DELETE FROM signing_holds WHERE apex = ?1",
                ),
                // From now on a cache takes the DNSKEY set of the other key file. So a key that was
                // ready before has to wait again, also where its key file comes back.
                (
                    is_other,
                    "UPDATE served_signed SET ds_ready = NULL, ds_ready_at = NULL WHERE apex = ?1",
                ),
            ];
            for (_, end) in ends.into_iter().filter(|(goes, _)| *goes) {
                transaction
                    .execute(end, params![apex])
                    .map_err(|error| StoreError::failed("ending a hold", &error))?;
            }
            receipt(transaction, release, basis, now)?;
            decide::within_limits(transaction)?;
            stored(transaction, apex)?
                .ok_or_else(|| StoreError::unreadable("witness", hex(apex), "no row"))
        })
    }
}

/// Write the decision of `release`, ended as applied.
fn receipt(
    transaction: &rusqlite::Transaction<'_>,
    release: &SigningRelease<'_>,
    basis: &SigningBasis,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let end = DecisionEnd {
        result: DecisionResult::Applied,
        at: now,
        problem: None,
        made: None,
    };
    let head = DecisionHead {
        command: release.command.clone(),
        kind: DecisionKind::Release,
        restore: basis.restore,
        decided_at: now,
        end: None,
    };
    decide::insert_head(transaction, &head, Some(&end))?;
    let serve = &release.serve;
    let target = SigningTarget {
        apex: serve.apex.clone(),
        zone_id: Some(serve.zone_id.clone()),
        base: serve.base,
        row: TargetRow::Signed(serve.row),
        fact: SignedFact::Set,
        ends_hold: release.hold.as_ref().map(|hold| hold.restore),
        source: Some(release.source),
        key_before: match release.served_key {
            ServedKey::Is(key) => Some(key),
            ServedKey::NotServed | ServedKey::NoKey => None,
        },
        key_after: Some(serve.key),
        frames: None,
        end: None,
        permission: Some(Permission::asked(release.audit)),
        retired_name: None,
        key_note: None,
        rollover: None,
    };
    decide::insert_target(
        transaction,
        release.command.as_str(),
        &StoredTarget {
            target,
            state: TargetState::Done,
            cleanup: Cleanup::None,
            problem: None,
        },
    )
}
