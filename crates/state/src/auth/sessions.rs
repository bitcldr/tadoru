//! The sessions that a person can see and end, and the most that an account has.
//!
//! Each delete here asks again, in its own write, whether the credential of the asker stands, what the
//! asker can do and whose session it is. So a right or a credential that went after the check of the
//! request ends nothing. Each session that a delete ends while it still counts has its row in the ledger
//! of the sessions, in the same write, and no session has two.

use std::net::IpAddr;

use rusqlite::{OptionalExtension, Transaction, params};
use tadoru_core::rights::{Touched, Word};
use tadoru_core::{Acting, UnixSeconds};

use super::outside::live::session_counts;
use super::session_acts::{SessionAction, write_act};
use super::{AccountCredential, AuthStore, ProvedBy, Session, groups};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// The most sessions of one account that count. A login past it ends the oldest one.
pub const SESSIONS_OF_AN_ACCOUNT: usize = 64;

/// The most characters of `User-Agent` that a session keeps.
const AGENT_KEPT: usize = 200;

/// Where a login came from, as its session keeps it.
#[derive(Debug, Clone, Default)]
pub struct LoginFrom {
    address: Option<IpAddr>,
    uid: Option<u32>,
    agent: Option<String>,
    /// Read in the write of the login. `None` takes the time of the new session.
    clock: Option<fn() -> UnixSeconds>,
}

impl LoginFrom {
    /// The client of a TCP door by its `address`, or the `uid` on the socket, and the octets of
    /// `User-Agent`. The text of the agent is that of a stranger, so it keeps printable ASCII alone,
    /// each other octet as `?`, and its first 200 characters. No direction mark and no escape of a
    /// terminal gets past. `clock` says which sessions of the account still count, inside the write.
    pub fn new(
        address: Option<IpAddr>,
        uid: Option<u32>,
        agent: Option<&[u8]>,
        clock: fn() -> UnixSeconds,
    ) -> Self {
        let kept = |octet: &u8| match *octet {
            0x20..=0x7e => char::from(*octet),
            _ => '?',
        };
        Self {
            address,
            uid,
            agent: agent.map(|octets| octets.iter().take(AGENT_KEPT).map(kept).collect()),
            clock: Some(clock),
        }
    }

    /// The address of a TCP door, which the ledger of the sessions has.
    pub(super) fn address(&self) -> Option<IpAddr> {
        self.address
    }

    /// The client as the session keeps it.
    fn client(&self) -> Option<String> {
        self.address
            .map(|address| address.to_string())
            .or_else(|| self.uid.map(|uid| format!("uid:{uid}")))
    }
}

impl From<Option<IpAddr>> for LoginFrom {
    fn from(address: Option<IpAddr>) -> Self {
        Self {
            address,
            ..Self::default()
        }
    }
}

/// A session as a list shows it: nothing that proves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedSession {
    pub id: String,
    pub account: String,
    pub created_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    /// The later of the stored time and the one that waits for its write.
    pub last_used_at: Option<UnixSeconds>,
    pub client: Option<String>,
    pub agent: Option<String>,
}

/// Who asks for a write: the account and what proved it, which the write asks again.
#[derive(Debug, Clone)]
pub struct Asker {
    pub account: String,
    pub proved: ProvedBy,
}

/// What an end of sessions did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum SessionsEnded {
    /// Done, with the count of the sessions that went.
    Ended(usize),
    /// No such session or account is there. Nothing is written.
    NotThere,
    /// It is of somebody else, and the asker is no administrator. Nothing is written. A caller of the
    /// asker must answer it as [`SessionsEnded::NotThere`].
    NotTheirs,
    /// The credential of the asker is gone or ran out, or its account is off. Nothing is written.
    Unproved,
}

/// What the revocation of a token did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum TokenRevoked {
    /// The token is gone.
    Revoked,
    /// No such token is there. Nothing is written.
    NotThere,
    /// It is of somebody else, and the asker is no administrator. Nothing is written.
    NotTheirs,
    /// The credential of the asker is gone or ran out, or its account is off. Nothing is written.
    Unproved,
}

/// What a session that took keeps of its login, and the end of the sessions of its account past
/// [`SESSIONS_OF_AN_ACCOUNT`], the oldest first by the time of their start and then by the order of
/// their rows. The new session stays, and one that ran out by the clock of this write does not count, so it
/// gets no row. Whether a session ended.
pub(super) fn opened(
    transaction: &Transaction<'_>,
    session: &Session,
    from: &LoginFrom,
) -> Result<bool, StoreError> {
    let failed = |error| StoreError::failed("starting a session", &error);
    transaction
        .execute(
            "UPDATE sessions SET client = ?2, agent = ?3 WHERE id = ?1",
            params![session.id, from.client(), from.agent],
        )
        .map_err(failed)?;
    let now = from.clock.map_or(session.created_at, |clock| clock());
    let others = i64::try_from(SESSIONS_OF_AN_ACCOUNT - 1).unwrap_or(i64::MAX);
    let past: Vec<String> = transaction
        .prepare(
            "SELECT id FROM sessions WHERE account = ?1 AND id <> ?2 AND expires_at > ?3
             ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?4",
        )
        .map_err(failed)?
        .query_map(
            params![session.account, session.id, now.value(), others],
            |row| row.get(0),
        )
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    // The server ends it by its own rule, not the person who logs in.
    let by = Acting::server();
    for id in &past {
        write_act(
            transaction,
            now,
            &by,
            SessionAction::End,
            &session.account,
            id,
        )?;
        transaction
            .execute("DELETE FROM sessions WHERE id = ?1", params![id])
            .map_err(failed)?;
    }
    Ok(!past.is_empty())
}

/// Whether the credential did not run out at `now`. The row of one that did stays until a prune or a
/// revoke.
fn lasts(
    transaction: &Transaction<'_>,
    credential: &AccountCredential,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let (table, id) = match credential {
        AccountCredential::Token(id) => ("tokens", id),
        AccountCredential::Session(id) => ("sessions", id),
    };
    transaction
        .query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {table}
                 WHERE id = ?1 AND (expires_at IS NULL OR expires_at > ?2))"
            ),
            params![id, now.value()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading a credential again", &error))
}

/// Whether `asker` can administer, by its own role or a group, as the store says at `now`. `None` where
/// its credential is gone, ran out or rests, its cookie has a new secret, or its account is off.
pub(super) fn administers(
    transaction: &Transaction<'_>,
    asker: &Asker,
    now: UnixSeconds,
) -> Result<Option<bool>, StoreError> {
    if !asker.proved.stands(transaction, &asker.account, now)?
        || !lasts(transaction, asker.proved.credential(), now)?
    {
        return Ok(None);
    }
    let whole = groups::rights_in(transaction, &asker.account, now, || {})?;
    Ok(whole.map(|whole| {
        whole
            .rights()
            .allows(&Touched::AdminOnly { needs: Word::Role })
    }))
}

impl AuthStore {
    /// The sessions that count at `now`, of the account `of` or of all, newest first. One whose login from outside
    /// does not count is not in it, so nobody sees a session that no request can use.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn sessions(
        &self,
        of: Option<&str>,
        now: UnixSeconds,
    ) -> Result<Vec<ListedSession>, StoreError> {
        let failed = |error| StoreError::failed("reading the sessions", &error);
        let connection = self.locked();
        let mut statement = connection
            .prepare(&format!(
                "SELECT id, account, created_at, expires_at, last_used_at, client, agent
                 FROM sessions
                 WHERE expires_at > ?1 AND (?2 IS NULL OR account = ?2) AND {}
                   AND account IN (SELECT id FROM accounts WHERE disabled_at IS NULL)
                 ORDER BY created_at DESC, rowid DESC",
                session_counts("sessions")
            ))
            .map_err(failed)?;
        let rows = statement
            .query_map(params![now.value(), of], |row| {
                Ok(ListedSession {
                    id: row.get(0)?,
                    account: row.get(1)?,
                    created_at: UnixSeconds::new(row.get(2)?),
                    expires_at: UnixSeconds::new(row.get(3)?),
                    last_used_at: row.get::<_, Option<i64>>(4)?.map(UnixSeconds::new),
                    client: row.get(5)?,
                    agent: row.get(6)?,
                })
            })
            .map_err(failed)?;
        let mut sessions = Vec::new();
        for row in rows {
            let mut session = row.map_err(failed)?;
            let waiting = self.unwritten_use(&AccountCredential::Session(session.id.clone()));
            session.last_used_at = session.last_used_at.max(waiting);
            sessions.push(session);
        }
        Ok(sessions)
    }

    /// End the session `id` for `asker`: its own, or any one for an administrator. `by` is who the row
    /// names. `clock` is read inside the write, so a wait for it lets no credential through that ran
    /// out in between.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn end_session(
        &self,
        asker: &Asker,
        id: &str,
        by: &Acting,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<SessionsEnded, StoreError> {
        let failed = |error| StoreError::failed("ending a session", &error);
        self.write(
            |transaction| {
                let now = clock();
                let Some(admin) = administers(transaction, asker, now)? else {
                    return Ok(SessionsEnded::Unproved);
                };
                let owner: Option<String> = transaction
                    .query_row(
                        &format!(
                            "SELECT account FROM sessions WHERE id = ?1 AND expires_at > ?2 AND {}",
                            session_counts("sessions")
                        ),
                        params![id, now.value()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(failed)?;
                let Some(owner) = owner else {
                    return Ok(SessionsEnded::NotThere);
                };
                if !(admin || owner == asker.account) {
                    return Ok(SessionsEnded::NotTheirs);
                }
                write_act(transaction, now, by, SessionAction::End, &owner, id)?;
                transaction
                    .execute("DELETE FROM sessions WHERE id = ?1", params![id])
                    .map_err(failed)?;
                Ok(SessionsEnded::Ended(1))
            },
            |ended| matches!(ended, SessionsEnded::Ended(_)),
        )
    }

    /// End the sessions of `account` for `asker`, all but `keep`: its own, or those of any account for an
    /// administrator. A session that ran out goes with no row, because it ended by itself. `clock` is
    /// read inside the write.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn end_sessions_of(
        &self,
        asker: &Asker,
        account: &str,
        keep: Option<&str>,
        by: &Acting,
        clock: &dyn Fn() -> UnixSeconds,
    ) -> Result<SessionsEnded, StoreError> {
        let failed = |error| StoreError::failed("ending the sessions of an account", &error);
        self.write(
            |transaction| {
                let now = clock();
                let Some(admin) = administers(transaction, asker, now)? else {
                    return Ok(SessionsEnded::Unproved);
                };
                // Before the read of the account, which a caller with no right does not get.
                if !(admin || account == asker.account) {
                    return Ok(SessionsEnded::NotTheirs);
                }
                let stands: bool = transaction
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = ?1)",
                        params![account],
                        |row| row.get(0),
                    )
                    .map_err(failed)?;
                if !stands {
                    return Ok(SessionsEnded::NotThere);
                }
                let counted: Vec<String> = transaction
                    .prepare(
                        "SELECT id FROM sessions
                         WHERE account = ?1 AND id IS NOT ?2 AND expires_at > ?3
                         ORDER BY created_at, rowid",
                    )
                    .map_err(failed)?
                    .query_map(params![account, keep, now.value()], |row| row.get(0))
                    .map_err(failed)?
                    .collect::<Result<_, _>>()
                    .map_err(failed)?;
                for id in &counted {
                    write_act(transaction, now, by, SessionAction::End, account, id)?;
                }
                transaction
                    .execute(
                        "DELETE FROM sessions WHERE account = ?1 AND id IS NOT ?2",
                        params![account, keep],
                    )
                    .map_err(failed)?;
                Ok(SessionsEnded::Ended(counted.len()))
            },
            |ended| matches!(ended, SessionsEnded::Ended(_)),
        )
    }
}
