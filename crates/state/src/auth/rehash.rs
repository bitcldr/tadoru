//! A new hash of the same password, for an account whose stored one has weaker settings.

use rusqlite::params;

use super::{AuthStore, StoreError, short_enough};

impl AuthStore {
    /// Put the verifier `after` in the place of `before` at the account `id`, where the account still has
    /// `before`. Both are of one password, which the caller checked against `before`. It says whether it did.
    ///
    /// Each verifier has a random salt, so the same text is the same password. That is all the write asks for.
    /// It is no new password: the mark, the time of the last change, the sessions, the tokens and the history
    /// stay. So a check of the password that is in progress still holds, because it stands on the mark. The
    /// log is cut as after a new password, or the weaker verifier stays in it.
    ///
    /// # Errors
    ///
    /// The errors of a write of the part. An `after` that no password can be checked against is refused, because
    /// it would lock the account out.
    pub fn renew_verifier(&self, id: &str, before: &str, after: &str) -> Result<bool, StoreError> {
        short_enough("verifier", after)?;
        if !tadoru_core::verifier_is_usable(after) {
            return Err(StoreError::refused(
                &"the new verifier is not one that a password can be checked against",
            ));
        }
        self.write(
            |transaction| {
                transaction
                    .execute(
                        "UPDATE accounts SET verifier = ?3 WHERE id = ?1 AND verifier = ?2",
                        params![id, before, after],
                    )
                    .map(|changed| changed == 1)
                    .map_err(|error| StoreError::failed("renewing a verifier", &error))
            },
            |renewed| *renewed,
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
