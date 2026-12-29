//! The API tokens that stop working soon, for good or until the next login of their person.

use rusqlite::params;
use tadoru_core::UnixSeconds;

use super::AuthStore;
use super::groups;
use super::outside::live::{TokensResting, tokens_rest, tokens_resting};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

impl AuthStore {
    /// How many API tokens work at `now` and end at `until` or before. A token of an account that is off does
    /// not work, one that rests does not either, and one with no end does not count.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn tokens_ending(&self, now: UnixSeconds, until: UnixSeconds) -> Result<usize, StoreError> {
        let failed = |error| StoreError::failed("counting the tokens that end soon", &error);
        let connection = self.locked();
        let snapshot = groups::snapshot(&connection)?;
        let mut statement = snapshot
            .prepare(
                "SELECT account, count(*) FROM tokens
                 WHERE kind = 'api' AND spent_at IS NULL AND expires_at > ?1 AND expires_at <= ?2
                   AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)
                 GROUP BY account",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map(params![now.value(), until.value()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(failed)?;
        let mut count = 0;
        for row in rows {
            let (account, tokens) = row.map_err(failed)?;
            if !tokens_rest(&snapshot, &account, now)? {
                count += usize::try_from(tokens).unwrap_or_default();
            }
        }
        Ok(count)
    }

    /// The accounts with API tokens that work at `now` and rest at `until` or before, because the last login of the
    /// person at the provider is too old then. The soonest comes first, and 100 accounts is the most.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn tokens_resting(
        &self,
        now: UnixSeconds,
        until: UnixSeconds,
    ) -> Result<Vec<TokensResting>, StoreError> {
        tokens_resting(&self.locked(), now, until)
    }
}
