//! The code of a second factor: the check of what a person typed, and the use of it.
//!
//! The check is slow and changes nothing. The use is one statement in the transaction of the write that the code
//! allows, so of two requests with one code one wins, and a write that does nothing uses no code up.

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;
use tadoru_core::totp::{LoginCode, RecoveryCode, TotpStep};

use super::{FactorId, SealKey};
use crate::auth::{AccountMark, AuthStore};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// A code that was right for one factor of one account. Only [`AuthStore::check_code`] makes one. It is not used
/// up yet: the write that takes it does that. Its `Debug` says nothing of the account, the factor or the code.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeChecked {
    account: String,
    factor: FactorId,
    matched: Matched,
}

#[derive(Clone, PartialEq, Eq)]
enum Matched {
    Step(TotpStep),
    /// The verifier of a recovery code, as its row has it.
    Recovery(String),
}

impl std::fmt::Debug for CodeChecked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CodeChecked(..)")
    }
}

/// What the check of a code found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum CodeVerdict {
    Right(CodeChecked),
    /// The code is not one of this factor, or it was used before.
    Wrong,
    /// The seed did not open, so no code of the phone can be right. A recovery code needs no seed. The factor
    /// stays on. The caller answers as for a wrong code, and logs why.
    NotOpened(NoSeed),
}

/// Why no code of a phone can be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoSeed {
    #[error("the server holds no key of the second factors")]
    NoKey,
    #[error("{0}")]
    Seal(#[from] super::NotOpened),
}

/// The stored form of a recovery code: the SHA-256 of its one spelling.
pub fn recovery_verifier(code: &RecoveryCode) -> String {
    tadoru_core::hash_token(&code.text())
}

impl AuthStore {
    /// Judge `code` for the factor of `account` that is on, at `now`. `None` where none is on.
    ///
    /// The caller asks only after the right password. The seed opens under `key`, and all three steps are computed
    /// for each code of a phone. A right verdict can be old by the write, which asks again.
    ///
    /// # Errors
    ///
    /// The errors of the store, which say nothing of the code.
    pub fn check_code(
        &self,
        account: &str,
        code: &LoginCode,
        key: Option<&SealKey>,
        now: UnixSeconds,
    ) -> Result<Option<CodeVerdict>, StoreError> {
        let Some(factor) = self
            .second_factor(account)?
            .filter(|factor| factor.confirmed_at.is_some())
        else {
            return Ok(None);
        };
        let matched = match code {
            LoginCode::Totp(code) => {
                let opened = key.ok_or(NoSeed::NoKey).and_then(|key| {
                    key.open(&factor.sealed, account, &factor.id)
                        .map_err(NoSeed::from)
                });
                match opened {
                    Ok(seed) => seed
                        .step_of(code, now)
                        .filter(|step| step.value() > factor.last_step.value())
                        .map(Matched::Step),
                    Err(why) => return Ok(Some(CodeVerdict::NotOpened(why))),
                }
            }
            LoginCode::Recovery(code) => {
                let verifier = recovery_verifier(code);
                is_unused(&self.locked(), account, &verifier)?
                    .then_some(Matched::Recovery(verifier))
            }
        };
        Ok(Some(matched.map_or(CodeVerdict::Wrong, |matched| {
            CodeVerdict::Right(CodeChecked {
                account: account.to_owned(),
                factor: factor.id,
                matched,
            })
        })))
    }

    /// How many recovery codes of `account` are not used yet.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn recovery_codes_left(&self, account: &str) -> Result<usize, StoreError> {
        self.locked()
            .query_row(
                "SELECT count(*) FROM recovery_codes WHERE account = ?1 AND used_at IS NULL",
                params![account],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("counting the recovery codes", &error))
    }
}

fn is_unused(connection: &Connection, account: &str, verifier: &str) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT 1 FROM recovery_codes WHERE account = ?1 AND verifier = ?2 AND used_at IS NULL",
            params![account, verifier],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
        .map_err(|error| StoreError::failed("reading a recovery code", &error))
}

impl CodeChecked {
    /// Whether the code was checked for `account`.
    pub(in crate::auth) fn is_of(&self, account: &str) -> bool {
        self.account == account
    }

    /// Whether it is a recovery code, and not one of the phone.
    pub(in crate::auth) fn is_recovery(&self) -> bool {
        matches!(self.matched, Matched::Recovery(_))
    }

    /// Use the code up at `now`, in the transaction of the write that it allows. `false` where another write used
    /// it, or the factor is not the one of the check any more, and then nothing changed.
    pub(in crate::auth) fn use_up(
        &self,
        transaction: &Transaction<'_>,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        let changed = match &self.matched {
            Matched::Step(step) => transaction.execute(
                "UPDATE second_factors SET last_step = ?1
                 WHERE account = ?2 AND id = ?3 AND confirmed_at IS NOT NULL AND last_step < ?1",
                params![step.value(), self.account, self.factor.0],
            ),
            Matched::Recovery(verifier) => transaction.execute(
                "UPDATE recovery_codes SET used_at = ?1
                 WHERE account = ?2 AND verifier = ?3 AND used_at IS NULL
                   AND EXISTS (SELECT 1 FROM second_factors
                               WHERE account = ?2 AND id = ?4 AND confirmed_at IS NOT NULL)",
                params![now.value(), self.account, verifier, self.factor.0],
            ),
        };
        changed
            .map(|rows| rows == 1)
            .map_err(|error| StoreError::failed("using the code of a second factor up", &error))
    }
}

/// What a login stands on: the mark that its account had with the password, and the code where it sent one.
#[derive(Debug, Clone, Copy)]
pub struct LoginStands<'a> {
    pub(in crate::auth) mark: &'a AccountMark,
    pub(in crate::auth) code: Option<&'a CodeChecked>,
}

impl<'a> LoginStands<'a> {
    pub fn new(mark: &'a AccountMark, code: Option<&'a CodeChecked>) -> Self {
        Self { mark, code }
    }
}

/// The password alone, which a factor that is on refuses.
impl<'a> From<&'a AccountMark> for LoginStands<'a> {
    fn from(mark: &'a AccountMark) -> Self {
        Self { mark, code: None }
    }
}
