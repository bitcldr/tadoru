//! Who stands behind a write that can make somebody an administrator.
//!
//! A write that gives the role `admin`, turns an administrator on again, or sets the password of another
//! account outlives the session that asked for it. So the person shows the own password again. The write
//! itself decides whether it needs that, by the rows of its own transaction: a group can get the role `admin`
//! between a look of the caller and the write.

use rusqlite::Transaction;
use tadoru_core::UnixSeconds;

use super::in_use::{PasswordWrite, PersonProved};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// Who stands behind a write.
#[derive(Clone, Copy)]
pub enum Vouch<'a> {
    /// The person at the host, who reads and writes the state file in any case. No route gives this one.
    Host,
    /// A request that showed nothing beside its credential.
    Nobody,
    /// The person behind a session, with the clock that the write reads for itself.
    Person(&'a PersonProved, &'a dyn Fn() -> UnixSeconds),
}

/// Why a write that asks who stands behind it did nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unproved {
    /// It needs the proof of the person, and none came.
    Needed,
    /// Something that the proof stood on changed, or the person is no administrator any more.
    Moved,
    /// The second factor of the person is on, so the password alone is no proof.
    FactorOn,
    /// The code of the second factor was right, and another write used it first.
    CodeUsed,
}

impl Vouch<'_> {
    /// Whether the write can go on, in its own transaction and before its first change. `needed` is what the
    /// write read there. A proof that comes is always spent, also where the write does not need it, so a
    /// caller that shows one never learns less than whether it still holds.
    ///
    /// A write that takes one of these goes through [`super::AuthStore::write_proved`], because a refusal after
    /// this must give the proof back.
    pub(super) fn stands(
        self,
        transaction: &Transaction<'_>,
        needed: bool,
    ) -> Result<Result<(), Unproved>, StoreError> {
        Ok(match self {
            Self::Host => Ok(()),
            Self::Nobody if needed => Err(Unproved::Needed),
            Self::Nobody => Ok(()),
            Self::Person(proved, clock) => match proved.spend_as_admin(transaction, clock())? {
                PasswordWrite::Done => Ok(()),
                PasswordWrite::Moved => Err(Unproved::Moved),
                PasswordWrite::FactorOn => Err(Unproved::FactorOn),
                PasswordWrite::CodeUsed => Err(Unproved::CodeUsed),
            },
        })
    }
}
