//! The end of a second factor: by its own person, by an administrator, by a person at the host, and by the setup
//! token that mends an administrator. After a leak of the key that seals the seeds, the host ends all of them.
//!
//! Nothing here opens a seal, so a key that is gone or wrong stops no removal. The mark of the account changes in
//! the same transaction. So a login, a new token or a new password that a check before it allowed writes nothing.

use rusqlite::{Transaction, params};
use tadoru_core::{Acting, UnixSeconds};

use super::second_factor::is_on;
use super::{
    Account, AccountAction, AccountMark, AuthStore, PasswordWrite, PersonProved, one_account,
    session_acts,
};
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

/// What a removal that a person proved did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum FactorTaken {
    /// The factor and the recovery codes are gone, and so many sessions of the account ended.
    Off { sessions: usize },
    /// No account has that identifier.
    Missing,
    /// No factor of the account is on. Nothing changed, also where a seed waits for its first code.
    WasOff,
    /// The proof does not hold any more, or the person has no right to it. Nothing changed.
    Refused(PasswordWrite),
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
                let sessions = taken_from(transaction, &account, None, by, now)?;
                Ok(match one_account(transaction, id)? {
                    Some(account) => FactorRemoved::Applied { account, sessions },
                    None => FactorRemoved::Missing,
                })
            },
            |removed| matches!(removed, FactorRemoved::Applied { .. }),
        )
    }

    /// Take the second factor and the recovery codes of the account `id` away for the person behind `proved`: the
    /// own ones, or those of any account for an administrator. The account gets a new mark.
    ///
    /// The own removal keeps the session of the proof, because the person showed the password and a code with it.
    /// The other sessions of the account end. An administrator ends all sessions of another account.
    ///
    /// # Errors
    ///
    /// The errors of the store. Nothing changed then.
    pub fn take_factor(
        &self,
        id: &str,
        proved: &PersonProved,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<FactorTaken, StoreError> {
        self.write_proved(
            |transaction| {
                let now = clock();
                let spent = match id == proved.account() {
                    true => proved.spend(transaction, now)?,
                    false => proved.spend_as_admin(transaction, now)?,
                };
                // Before the look at the account, so a person with no right learns nothing of it.
                if !spent.is_done() {
                    return Ok(FactorTaken::Refused(spent));
                }
                let Some(account) = one_account(transaction, id)? else {
                    return Ok(FactorTaken::Missing);
                };
                if !is_on(transaction, id)? {
                    return Ok(FactorTaken::WasOff);
                }
                // The session is one of the person, so another account has none to keep.
                let sessions = taken_from(transaction, &account, proved.session(), by, now)?;
                Ok(FactorTaken::Off { sessions })
            },
            |taken| matches!(taken, FactorTaken::Off { .. }),
            |taken| matches!(taken, FactorTaken::Off { .. }),
        )
    }

    /// The same as [`AuthStore::remove_factor`] for every account, in one transaction. No row of the two tables is left after it, also none whose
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
                        removed.sessions += taken_from(transaction, &account, None, by, now)?;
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

/// Delete the factor, a seed that waits and the recovery codes of `account`.
fn delete_rows(transaction: &Transaction<'_>, account: &str) -> Result<(), StoreError> {
    for table in [
        "DELETE FROM second_factors WHERE account = ?1",
        "DELETE FROM recovery_codes WHERE account = ?1",
    ] {
        transaction
            .execute(table, params![account])
            .map_err(|error| StoreError::failed("removing a second factor", &error))?;
    }
    Ok(())
}

/// Take the second factor of an administrator away in the write of the setup token that mends the account. That
/// write gives the new mark and ends the sessions. The history has a row where a factor was on.
pub(super) fn mended(
    transaction: &Transaction<'_>,
    (id, name): (&str, &str),
    by: &Acting,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let was_on = is_on(transaction, id)?;
    delete_rows(transaction, id)?;
    if was_on {
        super::write_change(
            transaction,
            now,
            by,
            AccountAction::FactorOff,
            (id, name),
            None,
        )?;
    }
    Ok(())
}

/// Take the factor and the codes of `account` away in its write, and give the count of the sessions that ended,
/// which are all but `keep`.
fn taken_from(
    transaction: &Transaction<'_>,
    account: &Account,
    keep: Option<&str>,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let failed = |error| StoreError::failed("removing a second factor", &error);
    delete_rows(transaction, &account.id)?;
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
    session_acts::end_other_sessions(transaction, &account.id, keep, by, now)
}
