//! Who stands behind a write of the accounts and the groups.
//!
//! The check of a request ends before its write starts. So the write asks again, in its own transaction, whether
//! the credential of the request still counts and whether its account can still administer.
//!
//! A write that gives the role `admin`, turns an administrator on again, or sets the password of another
//! account outlives the session that asked for it. So the person shows the own password again. The write
//! itself decides whether it needs that, by the rows of its own transaction: a group can get the role `admin`
//! between a look of the caller and the write.

use rusqlite::Transaction;
use tadoru_core::UnixSeconds;

use super::in_use::{PasswordWrite, PersonProved};
use super::sessions::{self, Asker};
use crate::error::StoreError;

#[cfg(test)]
pub(super) mod tests;

/// Who stands behind a write.
#[derive(Clone, Copy)]
pub enum Vouch<'a> {
    /// The person at the host, who reads and writes the state file in any case. No route gives this one.
    Host,
    /// A request with no account behind it. It can write nothing here.
    Nobody,
    /// A request that showed nothing beside its credential, with the clock that the write reads for itself.
    Asker(&'a Asker, &'a dyn Fn() -> UnixSeconds),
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
    /// The credential of the request is gone or ran out, or its account is off.
    Ended,
    /// The account of the request is no administrator any more.
    NoRight,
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
            Self::Nobody => Err(Unproved::Needed),
            // The right comes first, so one who lost it does not learn what the write needs.
            Self::Asker(asker, clock) => {
                match sessions::administers(transaction, asker, clock())? {
                    None => Err(Unproved::Ended),
                    Some(false) => Err(Unproved::NoRight),
                    Some(true) if needed => Err(Unproved::Needed),
                    Some(true) => Ok(()),
                }
            }
            Self::Person(proved, clock) => match proved.spend_as_admin(transaction, clock())? {
                PasswordWrite::Done => Ok(()),
                PasswordWrite::Moved => Err(Unproved::Moved),
                PasswordWrite::FactorOn => Err(Unproved::FactorOn),
                PasswordWrite::CodeUsed => Err(Unproved::CodeUsed),
            },
        })
    }
}
