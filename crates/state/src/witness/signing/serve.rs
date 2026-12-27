//! The writes of a signed version with no decision: a renewal, and the start that finishes one. And
//! the write that proves which rows a power cut leaves.

use std::collections::{BTreeMap, BTreeSet};

use dns_proto::Serial;
use rusqlite::{Transaction, params};
use tadoru_core::UnixSeconds;

use super::{BaseRow, MAX_ZONE_ID, NewRow, SigningBasis, decide, in_use, read};
use crate::error::StoreError;
use crate::witness::{
    SerialWitness, WitnessRow, WitnessState, WitnessWrite, apex_text, apply, hex, inside_bound,
    rolled_back, serve_allows, stored, upsert,
};

/// A signed version of a zone whose row moves to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedServe {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub zone_id: String,
    /// The row that the version replaces, or `None` for no row.
    pub base: Option<BaseRow>,
    pub row: NewRow,
    /// The identity of the key file of the version. A start passes the one of the prepared file.
    pub key: [u8; 32],
    /// The revision that ran when the version was judged.
    pub judged_in: Option<u64>,
}

impl SerialWitness {
    /// Move the row of each version of `serves` at `now`, and set "served signed", in one
    /// transaction. A version that its row names already moves nothing, so a second call is safe.
    /// It gives the row of each version as it stands after the write, in the order of `serves`.
    ///
    /// `basis.active` is the revision that the pointer names. The store can not read the pointer, so
    /// the caller reads it under the lock of the command applier, and syncs it before this call.
    /// Else a power cut can bring back an older pointer beside the new row.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, or where a version was judged
    /// in another revision. [`StoreError::SignedServeRefused`] while the facts of the signing are
    /// lost, for an apex that is held or that a decision owes, for a row that is neither the base nor
    /// the value of the version, for a row that does not allow the serve, and for another key file
    /// than the one of "served signed". [`StoreError::SigningFull`] and [`StoreError::WitnessFull`]
    /// past a limit. Each writes nothing.
    pub fn serve_signed(
        &self,
        serves: &[SignedServe],
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<Vec<WitnessRow>, StoreError> {
        self.signing_write(decide::length_of(serves.len()), |transaction| {
            all_served(transaction, serves, basis, now)?;
            serves
                .iter()
                .map(|serve| {
                    stored(transaction, &serve.apex)?.ok_or_else(|| {
                        StoreError::unreadable("witness", hex(&serve.apex), "no row")
                    })
                })
                .collect()
        })
    }

    /// Whether [`SerialWitness::serve_signed`] takes `serves` together now, each limit included. It
    /// keeps nothing. A start asks it before a version takes the room of another one.
    ///
    /// # Errors
    ///
    /// The errors of [`SerialWitness::serve_signed`].
    pub fn would_serve(
        &self,
        serves: &[SignedServe],
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.queued(decide::length_of(serves.len()), |transaction| {
            rolled_back(transaction, |transaction| {
                all_served(transaction, serves, basis, now)
            })
        })
    }

    /// The row of each apex of `apexes`, or `None` for no row, as a power cut leaves them once this
    /// returns. Any other read can give a row that the disk does not hold, after a commit whose sync
    /// failed: this process then reads the row before it, and the next one the row after it.
    ///
    /// It writes a page for each apex, so its commit is a real one, and the sync of that commit
    /// covers the log before it. The time of a row moves to `now`, and at least by one second. For an
    /// apex with no row, a row goes in and out again.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, and
    /// [`StoreError::SignedServeRefused`] for an apex that is no name. A write that failed proves
    /// nothing.
    pub fn prove_rows(
        &self,
        apexes: &[Vec<u8>],
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<Vec<Option<WitnessRow>>, StoreError> {
        self.signing_write(decide::length_of(apexes.len()), |transaction| {
            decide::stands(transaction, basis)?;
            // Each one once: a second write moves the time again, and the first answer is then no
            // row that the commit leaves.
            let mut rows = BTreeMap::new();
            for apex in apexes {
                if !rows.contains_key(apex) {
                    rows.insert(apex, proved(transaction, apex, now)?);
                }
            }
            Ok(apexes.iter().map(|apex| rows[apex].clone()).collect())
        })
    }
}

pub(super) fn refused(apex: &[u8], problem: &str) -> StoreError {
    StoreError::SignedServeRefused {
        apex: apex_text(apex).unwrap_or_default(),
        problem: problem.to_owned(),
    }
}

/// Move the row of each version of `serves`, by the checks of [`SerialWitness::serve_signed`].
fn all_served(
    transaction: &Transaction<'_>,
    serves: &[SignedServe],
    basis: &SigningBasis,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    decide::stands(transaction, basis)?;
    if basis.lost.is_some() {
        return Err(refused(
            &[],
            "the facts of the signing are lost, and a start holds each zone first",
        ));
    }
    let lost = decide::history_lost(transaction)?;
    let mut apexes = BTreeSet::new();
    for serve in serves {
        if !apexes.insert(&serve.apex) {
            return Err(refused(&serve.apex, "the apex has two versions"));
        }
        if serve.judged_in != basis.active {
            return Err(decide::REVISION);
        }
        served(transaction, serve, lost, now)?;
    }
    decide::within_limits(transaction)
}

/// Move the row of `serve` and set "served signed": see [`SerialWitness::serve_signed`].
fn served(
    transaction: &Transaction<'_>,
    serve: &SignedServe,
    lost: bool,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let apex = serve.apex.as_slice();
    if read::hold(transaction, apex)?.is_some() {
        return Err(refused(
            apex,
            "the apex is held, and no signed version ends that",
        ));
    }
    if decide::is_owed(transaction, apex)? {
        return Err(refused(apex, "an open decision owes the apex"));
    }
    match read::served_signed_with(transaction, apex)? {
        None => {}
        Some(Some(key)) if key == serve.key => {}
        Some(Some(_)) => {
            return Err(refused(
                apex,
                "the apex is served signed with another key file",
            ));
        }
        // An archive brought the apex, and nothing says which key its parent names.
        Some(None) => {
            return Err(refused(
                apex,
                "this node never signed the apex with a key, so only a decision serves it",
            ));
        }
    }
    moves(transaction, serve, lost, now)
}

/// Move the row of `serve` and set "served signed" with its key, by the rule of a serve. The caller
/// looked at the hold, the decisions and the key that stands.
pub(super) fn moves(
    transaction: &Transaction<'_>,
    serve: &SignedServe,
    lost: bool,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let apex = serve.apex.as_slice();
    if apex_text(apex).is_none() {
        return Err(refused(apex, "the apex is no name in lowercased wire form"));
    }
    if serve.zone_id.is_empty() || serve.zone_id.len() > MAX_ZONE_ID {
        return Err(refused(
            apex,
            "the id of the zone is empty or past its limit",
        ));
    }
    let old = stored(transaction, apex)?;
    if !decide::is_base_or_new(old.as_ref(), serve.base, Some(serve.row)) {
        return Err(refused(
            apex,
            "the row of the witness is neither the base nor the value of the version",
        ));
    }
    let old = old.map(inside_bound).transpose()?;
    let row = decide::moved(old.as_ref(), (apex, Some(&serve.zone_id)), serve.row, now);
    serve_allows(old.as_ref(), &row, lost).map_err(|problem| refused(apex, problem))?;
    apply(transaction, &WitnessWrite::Serve(row), lost)?;
    in_use::committed(
        transaction,
        apex,
        (Some(serve.key), serve.row.serial),
        None,
        now,
    )
}

/// The row of `apex`, after a write that puts its page into the log.
fn proved(
    transaction: &Transaction<'_>,
    apex: &[u8],
    now: UnixSeconds,
) -> Result<Option<WitnessRow>, StoreError> {
    if apex_text(apex).is_none() {
        return Err(refused(apex, "the apex is no name in lowercased wire form"));
    }
    let failed = |error| StoreError::unwritten("proving a row of the witness", &error);
    let Some(mut row) = stored(transaction, apex)? else {
        let serial = Serial::new(0);
        upsert(
            transaction,
            &WitnessRow {
                apex: apex.to_vec(),
                first: serial,
                serial,
                digest: None,
                digest_version: 0,
                state: WitnessState::Fenced,
                zone_id: None,
                served_at: now,
                max_expire: None,
                spent_at: None,
            },
        )?;
        transaction
            .execute("DELETE FROM witness WHERE apex = ?1", [apex])
            .map_err(failed)?;
        return Ok(None);
    };
    // SQLite writes no page for an update that changes no octet of it, so the time has to move.
    let old = row.served_at.value();
    let moved = match old.checked_add(1) {
        Some(next) => next.max(now.value()),
        None => old - 1,
    };
    transaction
        .execute(
            "UPDATE witness SET served_at = ?2 WHERE apex = ?1",
            params![apex, moved],
        )
        .map_err(failed)?;
    row.served_at = UnixSeconds::new(moved);
    Ok(Some(row))
}
