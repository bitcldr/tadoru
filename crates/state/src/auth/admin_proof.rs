//! The proof of a person who must also be an administrator, in the transaction of the write that it is
//! for.

use rusqlite::Transaction;
use tadoru_core::UnixSeconds;

use super::{PasswordWrite, PersonProved, groups};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

impl PersonProved {
    /// Use the proof for an act that only an administrator does. It is [`PersonProved::spend`], and then the
    /// right of the person. [`PasswordWrite::Moved`] also where the person is no administrator any more. The
    /// write goes on only at [`PasswordWrite::Done`]. The right is read here, by the own role or a group,
    /// because a change of a group moves no mark of an account.
    ///
    /// # Errors
    ///
    /// The errors of the store, and those of a role of the account or of one of its groups.
    #[allow(dead_code, reason = "no write of an administrator takes it yet")]
    pub(super) fn spend_as_admin(
        &self,
        transaction: &Transaction<'_>,
        now: UnixSeconds,
    ) -> Result<PasswordWrite, StoreError> {
        let spent = self.spend(transaction, now)?;
        if spent != PasswordWrite::Done {
            return Ok(spent);
        }
        let whole = groups::rights_in(transaction, self.account(), || {})?;
        Ok(match whole.is_some_and(|whole| whole.rights().is_admin()) {
            true => PasswordWrite::Done,
            false => PasswordWrite::Moved,
        })
    }
}
