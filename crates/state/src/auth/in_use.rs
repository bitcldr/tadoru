//! Whether an account is in use, and the mark that a slow check of it stands on.
//!
//! An account can be off. Then nobody logs in to it, its sessions are gone, and its tokens rest: they stay
//! in the table and work again when the account is on again. The reads of this file give a credential only
//! while its account is on, so a caller cannot forget to ask.

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use tadoru_core::UnixSeconds;

use super::{AuthStore, Session, Token, read_session, read_token};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// Migration 7 of the accounts. A column that a build does not write yet is empty.
///
/// `mark` is never null, so a copy of the part from outside cannot bring an account without one. The
/// default is for the rows of before, and the update gives each of them a mark of its own. A row that still
/// has the default works as any other: a check compares the mark of one account with an older read of the
/// same account, and each change makes a random one.
pub(super) const MIGRATION_7: &str = "
    -- Since when the account is off, or null for one in use.
    ALTER TABLE accounts ADD COLUMN disabled_at INTEGER;
    -- 16 random bytes, new at each change of what proves the account or of what it can do.
    ALTER TABLE accounts ADD COLUMN mark BLOB NOT NULL
        DEFAULT x'00000000000000000000000000000000' CHECK (length(mark) = 16);
    UPDATE accounts SET mark = randomblob(16);
    -- Where the session began, with which program, through which login from outside, and when the person
    -- last confirmed it.
    ALTER TABLE sessions ADD COLUMN client TEXT CHECK (length(CAST(client AS BLOB)) <= 64);
    ALTER TABLE sessions ADD COLUMN agent TEXT CHECK (length(CAST(agent AS BLOB)) <= 800);
    ALTER TABLE sessions ADD COLUMN through BLOB CHECK (length(through) = 16);
    ALTER TABLE sessions ADD COLUMN identity TEXT CHECK (length(CAST(identity AS BLOB)) <= 64);
    ALTER TABLE sessions ADD COLUMN confirmed_at INTEGER;
    -- The account that made the token, where that is another one, and when the token last worked.
    ALTER TABLE tokens ADD COLUMN made_by TEXT CHECK (length(CAST(made_by AS BLOB)) <= 1024);
    ALTER TABLE tokens ADD COLUMN last_used_at INTEGER;
";

/// The mark of an account: a new one at each change of its password or its role, and each time that it goes
/// off or on.
///
/// A check that takes long, such as a hash of a password, reads the mark with what it checks, and its write
/// asks for the same mark. A comparison of the values misses a change that somebody took back in between.
/// The mark is no secret, and no answer has it.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountMark([u8; 16]);

impl AccountMark {
    pub(super) fn generate() -> Self {
        Self(rand::random())
    }

    pub(crate) const fn from_store(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(super) const fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl std::fmt::Debug for AccountMark {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccountMark(..)")
    }
}

/// The credential that a request stands on, by its public identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountCredential {
    Token(String),
    Session(String),
}

impl AuthStore {
    /// The token `id`, but only while the account that it acts as is on. A setup token acts as nobody, so it
    /// is never one of these. The caller decides about the end.
    ///
    /// # Errors
    ///
    /// The errors of the store, and of a row that does not read.
    pub fn token_in_use(&self, id: &str) -> Result<Option<Token>, StoreError> {
        self.locked()
            .query_row(
                "SELECT id, verifier, kind, account, created_at, expires_at, spent_at, label
                 FROM tokens WHERE id = ?1
                   AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)",
                params![id],
                read_token,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a token", &error))?
            .transpose()
    }

    /// The session `id`, but only while its account is on. The caller decides about the end.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn session_in_use(&self, id: &str) -> Result<Option<Session>, StoreError> {
        self.locked()
            .query_row(
                "SELECT id, verifier, account, csrf, created_at, expires_at
                 FROM sessions WHERE id = ?1
                   AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)",
                params![id],
                read_session,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a session", &error))
    }
}

/// Whether `credential` is still a credential of `account`, and the account is on.
pub(super) fn stands(
    connection: &Connection,
    account: &str,
    credential: &AccountCredential,
) -> Result<bool, StoreError> {
    let (table, id) = match credential {
        AccountCredential::Token(id) => ("tokens", id),
        AccountCredential::Session(id) => ("sessions", id),
    };
    connection
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {table} JOIN accounts ON accounts.id = {table}.account
                 WHERE {table}.id = ?1 AND accounts.id = ?2 AND accounts.disabled_at IS NULL)"
            ),
            params![id, account],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading a credential again", &error))
}

/// Turn the account `id` off or on, with a new mark. The caller ends the sessions and writes the history.
pub(super) fn switch(
    transaction: &Transaction<'_>,
    id: &str,
    off: bool,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "UPDATE accounts SET disabled_at = ?2, mark = ?3, updated_at = ?4 WHERE id = ?1",
            params![
                id,
                off.then_some(now.value()),
                AccountMark::generate().bytes(),
                now.value()
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("turning an account off or on", &error))
}

/// What the history says of an account that is on again: how many of its tokens work again, or nothing where
/// none does.
pub(super) fn tokens_again(
    transaction: &Transaction<'_>,
    id: &str,
    now: UnixSeconds,
) -> Result<Option<String>, StoreError> {
    let tokens: i64 = transaction
        .query_row(
            "SELECT count(*) FROM tokens
             WHERE account = ?1 AND kind = 'api' AND spent_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![id, now.value()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("counting an account's tokens", &error))?;
    Ok(match tokens {
        0 => None,
        1 => Some(String::from("1 API token works again")),
        more => Some(format!("{more} API tokens work again")),
    })
}
