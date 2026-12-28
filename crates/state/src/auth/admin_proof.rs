//! The proof of a person who must also be an administrator, in the transaction of the write that it is
//! for.

use rusqlite::Transaction;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::{Authority, Word};

use super::{AuthStore, PasswordWrite, PersonProved, Unproved, groups};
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
    pub(super) fn spend_as_admin(
        &self,
        transaction: &Transaction<'_>,
        now: UnixSeconds,
    ) -> Result<PasswordWrite, StoreError> {
        let spent = self.spend(transaction, now)?;
        if spent != PasswordWrite::Done {
            return Ok(spent);
        }
        let whole = groups::rights_in(transaction, self.account(), now, || {})?;
        Ok(match whole.is_some_and(|whole| whole.rights().is_admin()) {
            true => PasswordWrite::Done,
            false => PasswordWrite::Moved,
        })
    }
}

impl AuthStore {
    /// Use `proved` for one change of the configuration, and give the word that the change comes on: the rights
    /// of the person and the kind of the proof, both read in the transaction that uses it up. So no caller
    /// chooses how strong the word is, and rights that went after the guard read them give none.
    ///
    /// `began_as_admin` says what the caller was when the request began. An admin who is none any more gets
    /// [`Unproved::Moved`]. A person who began with fewer rights gets the word with those: such a person sends a
    /// proof with a change that needs none, and the applier judges it. A refusal uses nothing up.
    ///
    /// The change can fail after this. Then the code is used up all the same.
    ///
    /// # Errors
    ///
    /// The errors of the store, and those of a role of the account or of one of its groups.
    pub fn spend_for_change(
        &self,
        proved: &PersonProved,
        began_as_admin: bool,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<Result<Authority, Unproved>, StoreError> {
        // Before the wait for the write, so the age of the rights is never less than it is.
        let read = std::time::Instant::now();
        self.write_proved(
            |transaction| {
                let now = clock();
                match proved.spend(transaction, now)? {
                    PasswordWrite::Done => {}
                    PasswordWrite::Moved => return Ok(Err(Unproved::Moved)),
                    PasswordWrite::FactorOn => return Ok(Err(Unproved::FactorOn)),
                    PasswordWrite::CodeUsed => return Ok(Err(Unproved::CodeUsed)),
                }
                let whole = groups::rights_in(transaction, proved.account(), now, || {})?;
                Ok(match whole.map(|whole| whole.rights()) {
                    Some(rights) if rights.is_admin() || !began_as_admin => {
                        Ok(Authority::Account {
                            rights,
                            word: proved.word(),
                            read,
                        })
                    }
                    Some(_) | None => Err(Unproved::Moved),
                })
            },
            Result::is_ok,
            |_| false,
        )
    }
}

impl PersonProved {
    /// How strong the proof is once it is used up. A code of the phone alone makes the strongest word, and
    /// neither a recovery code does nor an account that has a factor and showed none.
    fn word(&self) -> Word {
        match self.has_code() && !self.has_recovery_code() {
            true => Word::ProofByPhone,
            false => Word::Proof,
        }
    }
}
