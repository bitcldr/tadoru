//! The keys that a zone is served with: since which version its key file signs, and which
//! ZSK the last look saw, since when.
//!
//! A change of a key file replaces a key in the caches of the world, so each step of a rollover waits
//! from the first version of its key file. [`KeyBrought`] is that version. Each function that writes
//! `served_signed.key` is here, because one rule joins the key with that version and with the waits
//! that count for it.

use dns_proto::Serial;
use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::read::ChangedKey;
use super::{SigningBasis, TargetRollover, decide, rollovers};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, apex_text};

/// The eleventh migration of the part `serials`: the first version of the key file of an apex, and the
/// ZSK that the last look saw, with its age. A row of an earlier build has none of them, because nothing says when its
/// key file began to sign.
pub(in crate::witness) const MIGRATION_11: &str = "
    -- The serial of the first version that this node committed with the key file in `key`, and when,
    -- or both NULL where nothing says it. Its write starts no wait again, only a change of `key`.
    ALTER TABLE served_signed ADD COLUMN brought INTEGER
        CHECK (brought IS NULL OR brought BETWEEN 0 AND 4294967295);
    ALTER TABLE served_signed ADD COLUMN brought_at INTEGER
        CHECK ((brought_at IS NULL) = (brought IS NULL));

    -- The SHA-256 digest of the DNSKEY data of the ZSK that the last look saw as the active one, and
    -- the first look that saw it so, by the wall clock, or both NULL while no look saw one. The key can
    -- be of an earlier key file than the one in `key`.
    ALTER TABLE served_signed ADD COLUMN zsk BLOB
        CHECK (zsk IS NULL OR length(zsk) = 32);
    ALTER TABLE served_signed ADD COLUMN zsk_since INTEGER
        CHECK ((zsk_since IS NULL) = (zsk IS NULL));
";

/// The first version that this node committed with the key file of an apex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyBrought {
    pub serial: Serial,
    pub at: UnixSeconds,
}

/// The ZSK of an apex that the last look saw as the active one. It can be of an earlier key file,
/// because a change of keys leaves it as it was until the next look. A reader uses `since` only where
/// `key` is the digest of the active ZSK of the key file that it read. With any other digest, the age
/// of the active ZSK is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveZsk {
    /// The SHA-256 digest of the DNSKEY data of the key.
    pub key: [u8; 32],
    /// The first look that saw it as the active one, or the end of a rollover of it that a person
    /// cancelled, by the wall clock.
    pub since: UnixSeconds,
}

impl SerialWitness {
    /// Keep that `zsk` is the active ZSK of `apex` since `now`, where the row has another one, none, or
    /// a time after `now`. `key_file` is the identity of the key file in which the caller found it, and
    /// `zsk` is the SHA-256 digest of its DNSKEY data. It gives whether it wrote.
    ///
    /// Where nothing says which version brought the key file, it writes nothing. A change of keys that
    /// failed can leave a key file with a new ZSK while the old one still signs what is served, so the
    /// age of the new one does not begin yet.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, where the apex is not served
    /// signed, or where it is served signed with another key file. Each writes nothing.
    pub fn note_zsk(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        key_file: [u8; 32],
        zsk: [u8; 32],
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            zsk_in(transaction, apex, key_file, zsk, now)
        })
    }
}

/// [`SerialWitness::note_zsk`] in the transaction of the caller, once its basis stands.
pub(super) fn zsk_in(
    transaction: &Transaction<'_>,
    apex: &[u8],
    key_file: [u8; 32],
    zsk: [u8; 32],
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let failed = |error| StoreError::failed("keeping the ZSK of a zone", &error);
    let is_of_file: Option<bool> = transaction
        .query_row(
            "SELECT key IS ?2 FROM served_signed WHERE apex = ?1",
            params![apex, key_file],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    if is_of_file != Some(true) {
        return Err(StoreError::SigningStale {
            what: "key file of the zone",
        });
    }
    transaction
        .execute(
            "UPDATE served_signed SET zsk = ?2, zsk_since = ?3
             WHERE apex = ?1 AND brought IS NOT NULL
                 AND (zsk IS NOT ?2 OR zsk_since > ?3)",
            params![apex, zsk, now.value()],
        )
        .map(|written| written != 0)
        .map_err(failed)
}

/// Write that `apex` is served signed since `now` by a version with the serial `serial` and the key file
/// `key`. An apex that is there keeps its time, and it keeps the version that brought its key file
/// while the key file stays. So a renewal between two steps of a rollover starts no wait again, and the
/// goal and the statements stay. `rollover` is the step that brings another key file.
pub(super) fn committed(
    transaction: &Transaction<'_>,
    apex: &[u8],
    (key, serial): (Option<[u8; 32]>, Serial),
    rollover: Option<TargetRollover>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let ended = end_step_of_old_key(transaction, apex, key.as_ref())?;
    transaction
        .execute(
            "INSERT INTO served_signed (apex, name, since, key, brought, brought_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?3)
             ON CONFLICT (apex) DO UPDATE SET
                 key = excluded.key,
                 brought = CASE WHEN key IS NOT excluded.key OR brought IS NULL
                     THEN excluded.brought ELSE brought END,
                 brought_at = CASE WHEN key IS NOT excluded.key OR brought IS NULL
                     THEN excluded.brought_at ELSE brought_at END,
                 started = CASE WHEN key IS NOT excluded.key THEN NULL ELSE started END",
            params![
                apex,
                apex_text(apex).unwrap_or_default(),
                now.value(),
                key,
                serial.value()
            ],
        )
        .map_err(|error| StoreError::unwritten("writing that a zone is served signed", &error))?;
    match (rollover, ended) {
        (Some(step), true) => rollovers::settled(transaction, apex, step, now),
        _ => Ok(()),
    }
}

/// Write that the apex of `changed` goes on with the key file of after while no version of it is served:
/// its change of keys failed with that file in place. The next version says since when it signs. The
/// step of a rollover is made with the file, so it settles here too.
pub(super) fn replaced_alone(
    transaction: &Transaction<'_>,
    changed: &ChangedKey,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let (apex, key) = (changed.apex.as_slice(), &changed.after);
    let ended = end_step_of_old_key(transaction, apex, Some(key))?;
    transaction
        .execute(
            "UPDATE served_signed SET key = ?2, brought = NULL, brought_at = NULL,
                 started = NULL
             WHERE apex = ?1 AND key IS NOT ?2",
            params![apex, key],
        )
        .map_err(|error| StoreError::failed("writing the key file of a zone", &error))?;
    match (changed.rollover, ended) {
        (Some(step), true) => rollovers::settled(transaction, apex, step, now),
        _ => Ok(()),
    }
}

/// End the step of the rollover of `apex` where `key` is another key file than the one of the row: its
/// waits, its goal and what a person stated are about the one from before. It gives whether it did.
fn end_step_of_old_key(
    transaction: &Transaction<'_>,
    apex: &[u8],
    key: Option<&[u8; 32]>,
) -> Result<bool, StoreError> {
    let is_other: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed WHERE apex = ?1 AND key IS NOT ?2)",
            params![apex, key],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    if is_other {
        rollovers::step_ended(transaction, apex)?;
    }
    Ok(is_other)
}

/// Forget the version that brought each key file, and each ZSK. A restore runs it: what is served after
/// it can be older than what the rows say, so a wait from that version can be too short, and a new ZSK
/// can have signed it. That a first DS wait ended stays, because it is about the caches and one key.
pub(super) fn forgotten(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    transaction
        .execute(
            "UPDATE served_signed
             SET brought = NULL, brought_at = NULL, zsk = NULL, zsk_since = NULL,
                 started = NULL",
            [],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("forgetting the keys in use", &error))
}
