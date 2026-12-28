//! The API tokens that stop working soon, for good or until the next login of their person.

use rusqlite::params;
use tadoru_core::UnixSeconds;

use super::AuthStore;
use super::outside::live::{TokensResting, tokens_resting};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

impl AuthStore {
    /// How many API tokens work at `now` and end at `until` or before. A token of an account that is off does
    /// not work, and one with no end does not count.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn tokens_ending(&self, now: UnixSeconds, until: UnixSeconds) -> Result<usize, StoreError> {
        let count: i64 = self
            .locked()
            .query_row(
                "SELECT count(*) FROM tokens
                 WHERE kind = 'api' AND spent_at IS NULL AND expires_at > ?1 AND expires_at <= ?2
                   AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)",
                params![now.value(), until.value()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("counting the tokens that end soon", &error))?;
        Ok(usize::try_from(count).unwrap_or_default())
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
