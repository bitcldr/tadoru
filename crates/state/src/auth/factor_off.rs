//! The way back into an account whose second factor is lost, and the end of all of them after a leak of the key
//! that seals the seeds. A person at the host asks for both.
//!
//! Nothing here opens a seal, so a key that is gone or wrong stops no removal. The mark of the account changes in
//! the same transaction. So a login, a new token or a new password that a check before it allowed writes nothing.

use rusqlite::{Transaction, params};
use tadoru_core::{Acting, UnixSeconds};

use super::{Account, AccountAction, AccountMark, AuthStore, one_account, session_acts};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// Each account that has a second factor, a seed that waits for its first code, or a recovery code.
const HOLDERS: &str =
    "SELECT account FROM second_factors UNION SELECT account FROM recovery_codes ORDER BY account";

/// What the removal of the second factor of one account did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactorRemoved {
    /// No account has that identifier.
    Missing,
    /// The account had no factor, no seed that waits and no recovery code, so nothing changed.
    Nothing(Account),
    /// They are gone, and so many sessions of the account ended. The account is the one after the change.
    Applied { account: Account, sessions: usize },
}

/// What the removal of every second factor did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorsRemoved {
    /// How many accounts had a factor, a seed that waits or a recovery code.
    pub accounts: usize,
    /// How many sessions of these accounts ended.
    pub sessions: usize,
}

impl AuthStore {
    /// Take the second factor and the recovery codes of the account `id` away, end its sessions, and give it a new
    /// mark. Its password, its role and its API tokens stay.
    ///
    /// # Errors
    ///
    /// The errors of the store. Nothing changed then.
    pub fn remove_factor(
        &self,
        id: &str,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<FactorRemoved, StoreError> {
        self.write(
            |transaction| {
                let Some(account) = one_account(transaction, id)? else {
                    return Ok(FactorRemoved::Missing);
                };
                if !holders(transaction)?.iter().any(|holder| holder == id) {
                    return Ok(FactorRemoved::Nothing(account));
                }
                let sessions = taken_from(transaction, &account, by, now)?;
                Ok(match one_account(transaction, id)? {
                    Some(account) => FactorRemoved::Applied { account, sessions },
                    None => FactorRemoved::Missing,
                })
            },
            |removed| matches!(removed, FactorRemoved::Applied { .. }),
        )
    }

    /// The same for every account, in one transaction. No row of the two tables is left after it, also none whose
    /// account is gone.
    ///
    /// # Errors
    ///
    /// The errors of the store. Nothing changed then.
    pub fn remove_every_factor(
        &self,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<FactorsRemoved, StoreError> {
        self.write(
            |transaction| {
                let mut removed = FactorsRemoved {
                    accounts: 0,
                    sessions: 0,
                };
                for id in holders(transaction)? {
                    removed.accounts += 1;
                    if let Some(account) = one_account(transaction, &id)? {
                        removed.sessions += taken_from(transaction, &account, by, now)?;
                    }
                }
                for table in ["DELETE FROM second_factors", "DELETE FROM recovery_codes"] {
                    transaction
                        .execute(table, [])
                        .map_err(|error| StoreError::failed("removing every factor", &error))?;
                }
                Ok(removed)
            },
            |removed| removed.accounts > 0,
        )
    }

    /// How many accounts have a second factor, a seed that waits for its first code, or a recovery code.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn factor_holders(&self) -> Result<usize, StoreError> {
        holders(&self.locked()).map(|holders| holders.len())
    }
}

fn holders(connection: &rusqlite::Connection) -> Result<Vec<String>, StoreError> {
    let failed = |error| StoreError::failed("reading who has a second factor", &error);
    let mut statement = connection.prepare(HOLDERS).map_err(failed)?;
    let rows = statement.query_map([], |row| row.get(0)).map_err(failed)?;
    rows.collect::<rusqlite::Result<_>>().map_err(failed)
}

/// Take the factor and the codes of `account` away in its write, and give the count of the sessions that ended.
fn taken_from(
    transaction: &Transaction<'_>,
    account: &Account,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let failed = |error| StoreError::failed("removing a second factor", &error);
    for table in [
        "DELETE FROM second_factors WHERE account = ?1",
        "DELETE FROM recovery_codes WHERE account = ?1",
    ] {
        transaction
            .execute(table, params![account.id])
            .map_err(failed)?;
    }
    transaction
        .execute(
            "UPDATE accounts SET mark = ?2, updated_at = ?3 WHERE id = ?1",
            params![account.id, AccountMark::generate().bytes(), now.value()],
        )
        .map_err(failed)?;
    super::write_change(
        transaction,
        now,
        by,
        AccountAction::FactorOff,
        (&account.id, &account.name),
        None,
    )?;
    // After the row of the removal, so the history says first why the sessions ended.
    session_acts::end_sessions(transaction, &account.id, by, now)
}
