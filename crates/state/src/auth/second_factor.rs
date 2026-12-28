//! The second factor of an account: its row, and the seal over the seed that its phone shares.
//!
//! The server must compute the code of a phone, so it needs the seed itself and not a hash of it. The seed
//! stands in the state file sealed with a key that is in a file of its own, so a copy of the state file alone
//! gives no codes. The owner of that file makes the key. This module has the cipher.
//!
//! A row whose seal does not open is still a factor that is on. Nothing here leaves such a row out, so a lost
//! key never turns the second factor of an account off.

use std::collections::HashMap;
use std::sync::Arc;

use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryRngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension as _, params};
use subtle::ConstantTimeEq as _;
use tadoru_core::UnixSeconds;
use tadoru_core::totp::{TotpSeed, TotpStep};
use zeroize::Zeroizing;

use super::{Account, AuthStore, every_account};
use crate::error::StoreError;

pub(crate) mod code;
pub(crate) mod enroll;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The version of the part that has the two tables of this file. An older part has neither.
pub(crate) const SINCE: u32 = 9;

/// The migration to [`SINCE`]. It makes two empty tables and touches no row.
///
/// The checks hold for each copy of the part too, so an archive from outside brings no other shape. SQLite ends a
/// text at a NUL in `length` and in `GLOB`, so a verifier is counted in octets and must hold no NUL.
pub(super) const MIGRATION: &str = "
    -- The second factor of an account: at most one.
    CREATE TABLE second_factors (
        account      TEXT    PRIMARY KEY NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        -- 16 random bytes, new for each seed. The seal covers them.
        id           BLOB    NOT NULL CHECK (length(id) = 16),
        -- The seed under the key of a file: the version, the nonce, the seed and the tag.
        sealed       BLOB    NOT NULL CHECK (length(sealed) = 61),
        -- When the person gave the first code. Null for a seed that waits for it, which is no factor yet.
        confirmed_at INTEGER,
        -- The newest step whose code was used. No code of it or of an older one is good again.
        last_step    INTEGER NOT NULL DEFAULT 0 CHECK (last_step >= 0),
        created_at   INTEGER NOT NULL,
        CHECK (confirmed_at IS NOT NULL OR last_step = 0)
    ) STRICT;

    -- The codes that open an account whose phone is lost, each good once. Only the SHA-256 of a code is here.
    CREATE TABLE recovery_codes (
        account      TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        verifier     TEXT    NOT NULL CHECK (
            length(CAST(verifier AS BLOB)) = 64
            AND verifier NOT GLOB '*[^0-9a-f]*'
            AND instr(verifier, char(0)) = 0
        ),
        used_at      INTEGER,
        PRIMARY KEY (account, verifier)
    ) STRICT;
";

/// The most recovery codes of an account.
const MAX_RECOVERY_CODES: usize = 10;

/// The version of the seal that this build makes, the first of the stored octets.
const VERSION: u8 = 1;

/// What the key seals. The tag covers it, so octets that this key sealed for another use never open as a seed.
const PURPOSE: &[u8] = b"totp\0";

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Where the encrypted seed starts and ends in the stored octets.
const SEED_AT: usize = 1 + NONCE_LEN;
const TAG_AT: usize = SEED_AT + TotpSeed::LEN;

/// The system gave no random octets, so no key was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the system gave no random octets")]
pub struct NoRandom;

/// The key that opens the seeds of the second factors. It cannot seal: see [`SealingKey`].
///
/// It has no `Clone` and no `==`, its `Debug` shows nothing of it, and its drop wipes it.
pub struct SealKey(Box<Zeroizing<[u8; SealKey::LEN]>>);

impl SealKey {
    /// The octets of a key.
    pub const LEN: usize = 32;

    /// A new random key.
    ///
    /// # Errors
    ///
    /// Where the system gives no random octets.
    pub fn generate() -> Result<Self, NoRandom> {
        let mut key = Self(Box::default());
        OsRng.try_fill_bytes(&mut key.0[..]).map_err(|_| NoRandom)?;
        Ok(key)
    }

    /// The key that a file holds. `None` for another length, and for octets that are all zero, which a fault of
    /// a disk can leave.
    pub fn of_octets(octets: &[u8]) -> Option<Self> {
        if octets.len() != Self::LEN || bool::from(octets.ct_eq(&[0; Self::LEN])) {
            return None;
        }
        let mut key = Self(Box::default());
        key.0.copy_from_slice(octets);
        Some(key)
    }

    /// The octets, for the file of the key.
    pub fn expose(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Whether the two are one key. It takes the same time for each pair.
    pub fn is(&self, other: &Self) -> bool {
        self.0[..].ct_eq(&other.0[..]).into()
    }

    /// The seed that was sealed for `account` as the factor `factor`.
    ///
    /// # Errors
    ///
    /// For octets of a version that this build does not know, and where the seal does not match: another key,
    /// another account, another factor, or a changed octet. The cipher cannot tell these apart.
    pub fn open(
        &self,
        sealed: &SealedSeed,
        account: &str,
        factor: &FactorId,
    ) -> Result<TotpSeed, NotOpened> {
        let stored = &sealed.0;
        if stored[0] != VERSION {
            return Err(NotOpened::UnknownVersion);
        }
        let mut seed = Zeroizing::new([0; TotpSeed::LEN]);
        seed.copy_from_slice(&stored[SEED_AT..TAG_AT]);
        let mut nonce = [0; NONCE_LEN];
        nonce.copy_from_slice(&stored[1..SEED_AT]);
        let mut tag = [0; TAG_LEN];
        tag.copy_from_slice(&stored[TAG_AT..]);
        // The cipher checks the tag before it decrypts, so a seal that does not match gives no octet.
        self.cipher()
            .decrypt_inout_detached(
                &nonce.into(),
                &covered(account, factor),
                (&mut seed[..]).into(),
                &tag.into(),
            )
            .map_err(|_| NotOpened::NoMatch)?;
        Ok(TotpSeed::new(*seed))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.expose().into())
    }

    fn seal_with<R: TryRngCore>(
        &self,
        random: &mut R,
        seed: &TotpSeed,
        account: &str,
        factor: &FactorId,
    ) -> Result<SealedSeed, NotSealed> {
        let mut nonce = [0; NONCE_LEN];
        random
            .try_fill_bytes(&mut nonce)
            .map_err(|_| NotSealed::NoRandom)?;
        let mut octets = Zeroizing::new(*seed.expose());
        let tag = self
            .cipher()
            .encrypt_inout_detached(
                &XNonce::from(nonce),
                &covered(account, factor),
                (&mut octets[..]).into(),
            )
            .map_err(|_| NotSealed::Cipher)?;
        let mut stored = [0; SealedSeed::LEN];
        stored[0] = VERSION;
        stored[1..SEED_AT].copy_from_slice(&nonce);
        stored[SEED_AT..TAG_AT].copy_from_slice(&octets[..]);
        stored[TAG_AT..].copy_from_slice(&tag);
        Ok(SealedSeed(stored))
    }
}

impl std::fmt::Debug for SealKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SealKey(<redacted>)")
    }
}

/// What the tag covers beside the seed. Only the account has a free length and it is last, so two different sets
/// never give the same octets.
fn covered(account: &str, factor: &FactorId) -> Vec<u8> {
    let mut covered = Vec::with_capacity(1 + PURPOSE.len() + factor.0.len() + account.len());
    covered.push(VERSION);
    covered.extend_from_slice(PURPOSE);
    covered.extend_from_slice(&factor.0);
    covered.extend_from_slice(account.as_bytes());
    covered
}

/// The key that seals a seed.
///
/// Only the owner of the file of the key makes one, after the file and its directories reached the disk. So no
/// power cut leaves a row on the disk without its key.
#[derive(Debug)]
pub struct SealingKey(Arc<SealKey>);

impl SealingKey {
    /// `key` can seal, because its file reached the disk.
    ///
    /// Nothing here can look at the file, so the caller has the duty: it calls this only after the file of `key` and
    /// each directory above it are synced, and after a new look found that file at its name with these octets. A
    /// caller that does not leaves rows that no key opens after a power cut. The one caller in the product is the
    /// owner of the file in `front`, and a test of the server holds that.
    pub fn of_durable(key: Arc<SealKey>) -> Self {
        Self(key)
    }

    /// Seal `seed` for `account` as the factor `factor`, with a new random nonce.
    ///
    /// # Errors
    ///
    /// Where the system gives no random octets.
    pub fn seal(
        &self,
        seed: &TotpSeed,
        account: &str,
        factor: &FactorId,
    ) -> Result<SealedSeed, NotSealed> {
        self.0.seal_with(&mut OsRng, seed, account, factor)
    }
}

/// Why a seed was not sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotSealed {
    #[error("the system gave no random octets")]
    NoRandom,
    #[error("the cipher refused the seed")]
    Cipher,
}

/// Why a sealed seed does not open. It names no account: the caller knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotOpened {
    #[error("the seal of the second factor has a version that this build does not know")]
    UnknownVersion,
    #[error("the seal of the second factor does not match")]
    NoMatch,
}

/// The public identifier of a seed, new for each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorId(pub(super) [u8; 16]);

impl FactorId {
    /// The identifier of these octets. They must be random.
    pub const fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }
}

/// A seed under its seal, as the state file holds it: the version, the nonce, the encrypted seed and the tag.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSeed(pub(super) [u8; SealedSeed::LEN]);

impl SealedSeed {
    /// The stored octets.
    pub const LEN: usize = TAG_AT + TAG_LEN;
}

impl std::fmt::Debug for SealedSeed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SealedSeed(..)")
    }
}

/// The second factor of an account, as its row holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactor {
    /// Which seed it is.
    pub id: FactorId,
    /// The seed. It can fail to open, and the factor is on all the same.
    pub sealed: SealedSeed,
    /// Since when it is on, or `None` for one that waits for its first code.
    pub confirmed_at: Option<UnixSeconds>,
    /// The newest step whose code was used.
    pub last_step: TotpStep,
    pub created_at: UnixSeconds,
}

/// A second factor that is on, as its person sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorOn {
    pub since: UnixSeconds,
    pub recovery_codes_left: usize,
}

/// A second factor that is on, with what its seal needs and the name of its account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedFactor {
    pub(crate) name: String,
    account: String,
    id: FactorId,
    sealed: SealedSeed,
}

impl SealedFactor {
    /// Whether `key` opens the seed.
    pub(crate) fn opens(&self, key: Option<&SealKey>) -> bool {
        key.is_some_and(|key| key.open(&self.sealed, &self.account, &self.id).is_ok())
    }
}

/// Each second factor that is on in the part `auth` of `connection`, by the name of its account. None where the part
/// is of a version before the second factors, or does not stand.
///
/// # Errors
///
/// The errors of the read.
pub(crate) fn all_on(connection: &Connection) -> Result<Vec<SealedFactor>, StoreError> {
    let failed = |error| StoreError::failed("reading the second factors of a restore", &error);
    let version: Option<u32> = connection
        .query_row(
            &format!(
                "SELECT version FROM {} WHERE part = ?1",
                sqlite_base::part::SCHEMA_PARTS
            ),
            [sqlite_base::part::Part::Auth.name()],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    if version.is_none_or(|version| version < SINCE) {
        return Ok(Vec::new());
    }
    let mut statement = connection
        .prepare(
            "SELECT accounts.name, accounts.id, second_factors.id, second_factors.sealed
             FROM second_factors JOIN accounts ON accounts.id = second_factors.account
             WHERE second_factors.confirmed_at IS NOT NULL ORDER BY accounts.name",
        )
        .map_err(failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok(SealedFactor {
                name: row.get(0)?,
                account: row.get(1)?,
                id: FactorId(row.get(2)?),
                sealed: SealedSeed(row.get(3)?),
            })
        })
        .map_err(failed)?;
    rows.collect::<Result<_, _>>().map_err(failed)
}

impl AuthStore {
    /// The second factor of `account`, also one that waits for its first code.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn second_factor(&self, account: &str) -> Result<Option<SecondFactor>, StoreError> {
        self.locked()
            .query_row(
                "SELECT id, sealed, confirmed_at, last_step, created_at
                 FROM second_factors WHERE account = ?1",
                params![account],
                |row| {
                    Ok(SecondFactor {
                        id: FactorId(row.get(0)?),
                        sealed: SealedSeed(row.get(1)?),
                        confirmed_at: row.get::<_, Option<i64>>(2)?.map(UnixSeconds::new),
                        last_step: TotpStep::new(row.get(3)?),
                        created_at: UnixSeconds::new(row.get(4)?),
                    })
                },
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a second factor", &error))
    }

    /// Whether the second factor of `account` is on. It reads no sealed octet, so one that does not open is on.
    ///
    /// # Errors
    ///
    /// The errors of the store. The caller must take an error for a factor that is on.
    pub fn factor_is_on(&self, account: &str) -> Result<bool, StoreError> {
        is_on(&self.locked(), account)
    }

    /// The second factor of `account` where one is on, and its recovery codes, from one moment. It reads no sealed
    /// octet. One that waits for its first code is not on.
    ///
    /// # Errors
    ///
    /// The errors of the store. The caller must not take an error for a factor that is off.
    pub fn factor_on(&self, account: &str) -> Result<Option<FactorOn>, StoreError> {
        self.locked()
            .query_row(
                "SELECT confirmed_at,
                        (SELECT count(*) FROM recovery_codes WHERE account = ?1 AND used_at IS NULL)
                 FROM second_factors WHERE account = ?1 AND confirmed_at IS NOT NULL",
                params![account],
                |row| {
                    Ok(FactorOn {
                        since: UnixSeconds::new(row.get(0)?),
                        recovery_codes_left: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a second factor that is on", &error))
    }

    /// Every account, and since when its second factor is on, from one moment.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn accounts_with_factors(&self) -> Result<Vec<(Account, Option<UnixSeconds>)>, StoreError> {
        let failed = |error| StoreError::failed("reading who has a second factor", &error);
        let connection = self.locked();
        // It ends with a rollback, which changes nothing.
        let read = connection.unchecked_transaction().map_err(failed)?;
        let accounts = every_account(&read)?;
        let mut statement = read
            .prepare(
                "SELECT account, confirmed_at FROM second_factors WHERE confirmed_at IS NOT NULL",
            )
            .map_err(failed)?;
        let since = statement
            .query_map([], |row| Ok((row.get(0)?, UnixSeconds::new(row.get(1)?))))
            .and_then(Iterator::collect::<rusqlite::Result<HashMap<String, UnixSeconds>>>)
            .map_err(failed)?;
        Ok(accounts
            .into_iter()
            .map(|account| {
                let on = since.get(&account.id).copied();
                (account, on)
            })
            .collect())
    }
}

/// The second factor of an account, as the read of the rights of a request found it.
#[derive(Debug)]
pub enum Factor {
    /// It is on. A seal that does not open is on too.
    On,
    /// None is on. A seed that waits for its first code is not on.
    Off,
    /// The store does not say. The caller must not take it for one of the other two.
    Unread(StoreError),
}

impl Factor {
    /// The factor of `account`, in the transaction that `connection` holds. The caller has the error to log.
    pub(super) fn of(connection: &Connection, account: &str) -> Self {
        match is_on(connection, account) {
            Ok(true) => Self::On,
            Ok(false) => Self::Off,
            Err(error) => Self::Unread(error),
        }
    }
}

/// Whether a write that a password proved must not run, because the second factor of `account` is on. Asked in the
/// transaction of that write. Where the store does not say, the factor counts as on, and the log has the error.
pub(super) fn refuses_password(connection: &Connection, account: &str) -> bool {
    is_on(connection, account).unwrap_or_else(|error| {
        tracing::error!(account, %error, "whether a second factor is on could not be read in the write of a login, a token or a password, so it counts as on");
        true
    })
}

pub(super) fn is_on(connection: &Connection, account: &str) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM second_factors
             WHERE account = ?1 AND confirmed_at IS NOT NULL)",
            params![account],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading whether a second factor is on", &error))
}

/// What the copy of the part in `schema` holds that no write of this store makes, or `None`: a row whose account
/// is not there, or too many recovery codes. For a copy, whose source comes from outside or is damaged. `schema`
/// is a plain name that the caller names, never a text of a file.
pub(crate) fn not_of_this_store(
    connection: &Connection,
    schema: &str,
) -> rusqlite::Result<Option<String>> {
    for table in ["second_factors", "recovery_codes"] {
        let orphan = connection
            .query_row(
                &format!("PRAGMA \"{schema}\".foreign_key_check({table})"),
                [],
                |_| Ok(()),
            )
            .optional()?;
        if orphan.is_some() {
            return Ok(Some(format!(
                "a row of {table} names an account that is not there"
            )));
        }
    }
    let held: usize = connection.query_row(
        &format!(
            "SELECT coalesce(max(held), 0) FROM (SELECT count(*) AS held
             FROM \"{schema}\".recovery_codes GROUP BY account)"
        ),
        [],
        |row| row.get(0),
    )?;
    Ok((held > MAX_RECOVERY_CODES).then(|| {
        format!(
            "it holds {held} recovery codes of one account, and {MAX_RECOVERY_CODES} is the most"
        )
    }))
}
