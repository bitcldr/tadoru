//! The end of a link between an account and a person of a login provider.

use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::{Acting, UnixSeconds};

use super::super::session_acts::end_sessions_through;
use super::super::sessions::administers;
use super::super::{
    AccountAction, AccountMark, Asker, AuthStore, MAX_TEXT, end_api_tokens, one_account,
    write_change,
};
use super::SOURCE;
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What the removal of a link did. Only [`LinkRemoved::Removed`] wrote something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum LinkRemoved {
    /// The link is gone, with its groups. So many sessions that came through it ended, and so many API tokens, where it
    /// was the last link of an account with no password.
    Removed { sessions: usize, tokens: usize },
    /// The account has no such link, or no such account is there.
    NotThere,
    /// The account is of somebody else, and the asker is no administrator. A caller of the asker must answer it as
    /// [`LinkRemoved::NotThere`].
    NotTheirs,
    /// It is the last way in of the own account.
    LastWayIn,
    /// The credential of the asker is gone or ran out, or its account is off.
    Unproved,
}

impl AuthStore {
    /// Take the link `link` of `account` away for `asker`: an own one, or any one for an administrator. The groups and
    /// the sessions that came through it go, and those of another link stay. The account gets a new mark, so a proof
    /// that is on its way fails. `clock` is read inside the write.
    ///
    /// Only a server can call this. The store of a command counts no login from outside, so the history would name none
    /// of the sessions that end here. A command that takes a link away needs another count first.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn remove_outside_link(
        &self,
        asker: &Asker,
        account: &str,
        link: &str,
        by: &Acting,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<LinkRemoved, StoreError> {
        self.write(
            |transaction| removed(transaction, asker, (account, link), by, clock()),
            |removed| matches!(removed, LinkRemoved::Removed { .. }),
        )
    }
}

/// The write of [`AuthStore::remove_outside_link`].
fn removed(
    transaction: &Transaction<'_>,
    asker: &Asker,
    (account, link): (&str, &str),
    by: &Acting,
    now: UnixSeconds,
) -> Result<LinkRemoved, StoreError> {
    let failed = |error| StoreError::failed("removing a link to a login provider", &error);
    let Some(admin) = administers(transaction, asker, now)? else {
        return Ok(LinkRemoved::Unproved);
    };
    // Before the read of the account, which a caller with no right does not get.
    let own = account == asker.account;
    if !(admin || own) {
        return Ok(LinkRemoved::NotTheirs);
    }
    let Some(held) = one_account(transaction, account)? else {
        return Ok(LinkRemoved::NotThere);
    };
    let issuer: Option<String> = transaction
        .query_row(
            "SELECT issuer FROM outside_identities WHERE id = ?1 AND account = ?2",
            params![link, account],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?;
    let Some(issuer) = issuer else {
        return Ok(LinkRemoved::NotThere);
    };
    // Another link is a way in where its provider is the one of now. A login there works also after its days.
    let (others, ways): (usize, usize) = transaction
        .query_row(
            "SELECT count(*), count(*) FILTER (WHERE source = ?3 AND issuer = (SELECT issuer FROM sign_in_state))
             FROM outside_identities WHERE account = ?1 AND id <> ?2",
            params![account, link, SOURCE],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(failed)?;
    if own && !held.has_password() && ways == 0 {
        return Ok(LinkRemoved::LastWayIn);
    }
    let sessions = end_sessions_through(transaction, account, link, by, now)?;
    transaction
        .execute("DELETE FROM outside_identities WHERE id = ?1", [link])
        .map_err(failed)?;
    transaction
        .execute(
            "UPDATE accounts SET mark = ?2, updated_at = ?3 WHERE id = ?1",
            params![account, AccountMark::generate().bytes(), now.value()],
        )
        .map_err(failed)?;
    write_change(
        transaction,
        now,
        by,
        AccountAction::LinkRemove,
        (&held.id, &held.name),
        Some(&issuer[..issuer.floor_char_boundary(MAX_TEXT)]),
    )?;
    let tokens = match others == 0 && !held.has_password() {
        true => end_api_tokens(transaction, &held.id, &held.name, by, now)?,
        false => 0,
    };
    Ok(LinkRemoved::Removed { sessions, tokens })
}
