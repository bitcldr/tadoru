//! The API tokens that stop working soon.

use rusqlite::params;
use tadoru_core::UnixSeconds;

use super::AuthStore;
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
}
