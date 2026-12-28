//! A token that an administrator makes for an account, and the tokens as a list shows them.

use rusqlite::{OptionalExtension, params};
use tadoru_core::{Acting, UnixSeconds};

use super::{
    AccountCredential, AuthStore, PasswordWrite, PersonProved, Token, TokenKind, insert_token,
    read_token, record_token, short_enough,
};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// What [`AuthStore::put_token_for`] did. Only [`TokenMade::Written`] wrote anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum TokenMade {
    Written,
    /// There is no such account.
    NotThere,
    /// The account is off.
    Off,
    /// The proof of the administrator does not hold, as [`PersonProved::spend_as_admin`] says it. It is never
    /// [`PasswordWrite::Done`].
    Refused(PasswordWrite),
}

/// A token as a list shows it, with what [`Token`] does not carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedToken {
    pub token: Token,
    /// The account that made it, where that is another one than the account that it acts as.
    pub made_by: Option<String>,
    /// The name of [`ListedToken::made_by`] now. `None` where that account is gone.
    pub made_by_name: Option<String>,
    /// The later of the stored time and the one that waits for its write.
    pub last_used_at: Option<UnixSeconds>,
}

impl AuthStore {
    /// Store an API token that acts as its account, for the administrator that `proved` names, but only while
    /// all that the proof stood on holds, the person is an administrator, and the account is there and on. The
    /// token and its history row are one transaction, and the row names both. A refusal gives the proof back.
    ///
    /// # Errors
    ///
    /// A token that is no API token of an account, and the errors of the store.
    pub fn put_token_for(
        &self,
        token: &Token,
        proved: &PersonProved,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<TokenMade, StoreError> {
        let Some(account) = token
            .account
            .as_deref()
            .filter(|_| token.kind == TokenKind::Api)
        else {
            return Err(StoreError::refused(
                &"an administrator makes an API token of an account",
            ));
        };
        short_enough("token", &token.id)?;
        short_enough("verifier", &token.verifier)?;
        // A token of the own account is made as each person makes one, so it names no maker.
        let maker = Some(proved.account()).filter(|maker| *maker != account);
        let failed = |error| StoreError::failed("making a token for an account", &error);
        self.write_proved(
            |transaction| {
                let now = clock();
                // Before the account is read, so a person with no right learns nothing of it.
                let spent = proved.spend_as_admin(transaction, now)?;
                if spent != PasswordWrite::Done {
                    return Ok(TokenMade::Refused(spent));
                }
                let off: Option<bool> = transaction
                    .query_row(
                        "SELECT disabled_at IS NOT NULL FROM accounts WHERE id = ?1",
                        params![account],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(failed)?;
                match off {
                    None => return Ok(TokenMade::NotThere),
                    Some(true) => return Ok(TokenMade::Off),
                    Some(false) => {}
                }
                insert_token(transaction, token)?;
                transaction
                    .execute(
                        "UPDATE tokens SET made_by = ?2 WHERE id = ?1",
                        params![token.id, maker],
                    )
                    .map_err(failed)?;
                record_token(transaction, token, by, now)?;
                Ok(TokenMade::Written)
            },
            |made| *made == TokenMade::Written,
            |_| false,
        )
    }

    /// Every token, newest first, for whoever lists them, with its maker and its last use.
    ///
    /// # Errors
    ///
    /// The errors of the store, and of a row that does not read.
    pub fn listed_tokens(&self) -> Result<Vec<ListedToken>, StoreError> {
        let failed = |error| StoreError::failed("listing tokens", &error);
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT held.id, held.verifier, held.kind, held.account, held.created_at, held.expires_at,
                        held.spent_at, held.label, held.made_by, maker.name, held.last_used_at
                 FROM tokens AS held LEFT JOIN accounts AS maker ON maker.id = held.made_by
                 ORDER BY held.created_at DESC, held.id",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map([], |row| {
                let token = read_token(row)?;
                let made_by: Option<String> = row.get(8)?;
                let made_by_name: Option<String> = row.get(9)?;
                let last_used: Option<i64> = row.get(10)?;
                Ok(token.map(|token| ListedToken {
                    token,
                    made_by,
                    made_by_name,
                    last_used_at: last_used.map(UnixSeconds::new),
                }))
            })
            .map_err(failed)?;
        let mut tokens = Vec::new();
        for row in rows {
            let mut listed = row.map_err(failed)??;
            let waiting = self.unwritten_use(&AccountCredential::Token(listed.token.id.clone()));
            listed.last_used_at = listed.last_used_at.max(waiting);
            tokens.push(listed);
        }
        Ok(tokens)
    }
}
