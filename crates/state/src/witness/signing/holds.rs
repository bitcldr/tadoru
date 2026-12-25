//! The holds that a start writes. The holds of a restore are in the module `restore` beside this.

use rusqlite::{Transaction, params};
use tadoru_core::UnixSeconds;

use super::{HoldWord, MAX_SIGNED_ROWS, RestoreId, SigningBasis, SigningHold, decide, read};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, apex_text, hex};

/// A hold that a start writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHold {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub word: HoldWord,
}

/// Why a start holds its apexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldCause {
    /// The key file of each of them is not the one that the server knows.
    KeyFile,
    /// The facts of the signing are lost, and these are all the apexes that can have been served
    /// signed. The write takes the mark of the loss away.
    LostFacts,
}

impl SerialWitness {
    /// Hold each apex of `holds` at `now`, in one transaction. An apex that is held already keeps
    /// its hold as it is. With [`HoldCause::LostFacts`], the same transaction takes the mark of the
    /// lost facts away. No other write does, so no apex can lose its one stop between the two.
    ///
    /// An end of signing that is owed at the apex takes the hold with it, where its record has the
    /// permission to leave: the person decided that already. Its cleanup compares the key file
    /// again ([`SerialWitness::clean`]). With no permission the target settles and the hold stays.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands: the apexes are those of an
    /// older loss. [`StoreError::SigningFull`] past [`MAX_SIGNED_ROWS`], and [`StoreError::Unreadable`] for an
    /// apex that is no lowercased name in wire form. Each writes nothing.
    pub fn hold(
        &self,
        holds: &[NewHold],
        cause: HoldCause,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Long, |transaction| {
            decide::stands(transaction, basis)?;
            for hold in holds {
                if read::hold(transaction, &hold.apex)?.is_none() {
                    put(transaction, (&hold.apex, hold.word), None, now)?;
                    transaction
                        .prepare_cached(
                            "UPDATE signing_targets SET ends_hold = 1, hold_restore = NULL
                             WHERE apex = ?1 AND state = 'owed' AND fact = 'end'
                             AND (evidence IS NOT NULL OR audit IS NOT NULL)",
                        )
                        .and_then(|mut statement| statement.execute([&hold.apex]))
                        .map_err(|error| {
                            StoreError::failed("giving a hold to an end of signing", &error)
                        })?;
                }
            }
            held_to_limit(transaction)?;
            if cause == HoldCause::LostFacts {
                transaction
                    .execute("UPDATE store SET signing_lost = NULL WHERE one = 1", [])
                    .map_err(|error| {
                        StoreError::failed("clearing the mark of the lost facts", &error)
                    })?;
            }
            Ok(())
        })
    }
}

/// Write the hold of `apex` with `word` and the restore `restore`, in place of the one that stands,
/// which keeps its time.
pub(super) fn put(
    transaction: &Transaction<'_>,
    (apex, word): (&[u8], HoldWord),
    restore: Option<RestoreId>,
    now: UnixSeconds,
) -> Result<SigningHold, StoreError> {
    let name = apex_text(apex).ok_or_else(|| {
        StoreError::unreadable(
            "signing_holds",
            hex(apex),
            "an apex that is no lowercased name in wire form",
        )
    })?;
    transaction
        .prepare_cached(
            "INSERT INTO signing_holds (apex, name, word, restore_id, since)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (apex) DO UPDATE SET word = excluded.word, restore_id = excluded.restore_id
             RETURNING since",
        )
        .and_then(|mut statement| {
            statement.query_row(
                params![
                    apex,
                    name,
                    word.word(),
                    restore.map(RestoreId::octets),
                    now.value()
                ],
                |row| row.get(0),
            )
        })
        .map(|since| SigningHold {
            apex: apex.to_vec(),
            word,
            restore,
            since: UnixSeconds::new(since),
        })
        .map_err(|error| StoreError::failed("writing a hold", &error))
}

/// Refuse more holds than [`MAX_SIGNED_ROWS`].
pub(super) fn held_to_limit(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let count: i64 = transaction
        .query_row("SELECT COUNT(*) FROM signing_holds", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("counting the holds", &error))?;
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    match count > MAX_SIGNED_ROWS {
        true => Err(StoreError::SigningFull {
            what: "holds",
            count,
            limit: MAX_SIGNED_ROWS,
        }),
        false => Ok(()),
    }
}
