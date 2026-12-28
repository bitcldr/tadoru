//! The ledger of the logins, the logouts and the ends of a session. Each row is in the transaction of
//! its act, so a session with no row of its login does not start, and one with no row of its end stays.
//!
//! A session that ran out has no row, and neither have the sessions that a restore ends, because no
//! person asked for either end.

use std::net::IpAddr;

use rusqlite::{OptionalExtension, Transaction, params};
use tadoru_core::{Acting, UnixSeconds, WayIn};

use super::outside::live::session_counts;
use super::{AuthStore, short_enough};
use crate::error::StoreError;

#[cfg(test)]
mod tests;

/// Migration 4 of the accounts. A row outlives its account and its session, so it refers to neither.
/// The bounds are in the schema, so a copy of the part cannot bring a longer text than a write can.
pub(super) const MIGRATION_4: &str = "
    CREATE TABLE session_acts (
        seq        INTEGER PRIMARY KEY AUTOINCREMENT,
        at         INTEGER NOT NULL,
        action     TEXT    NOT NULL CHECK (length(CAST(action AS BLOB)) BETWEEN 1 AND 64),
        -- The identifier of the account.
        object     TEXT    NOT NULL CHECK (length(CAST(object AS BLOB)) <= 1024),
        detail     TEXT    CHECK (length(CAST(detail AS BLOB)) <= 1024),
        actor      TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) <= 1024),
        actor_name TEXT    NOT NULL CHECK (length(CAST(actor_name AS BLOB)) <= 1024),
        how        TEXT    NOT NULL CHECK (length(CAST(how AS BLOB)) <= 64),
        credential TEXT    CHECK (length(CAST(credential AS BLOB)) <= 1024),
        client     TEXT    CHECK (length(CAST(client AS BLOB)) <= 64)
    ) STRICT;
    CREATE INDEX session_acts_by_account ON session_acts (object, seq);
";

/// Migration 6 of the accounts: the read of the oldest acts.
pub(super) const MIGRATION_6: &str = "CREATE INDEX session_acts_by_time ON session_acts (at, seq);";

/// The most acts of the sessions of one account that stay, whatever their age. So a flood of logins at
/// one account takes no row of another.
pub const SESSION_ACTS_OF_AN_ACCOUNT: usize = 1_000;

/// The most rows that one clean-up deletes.
const CLEAN_BATCH: usize = 1_000;

const _: () = assert!(
    super::MAX_TEXT <= 1024,
    "the bound of the schema of `session_acts`"
);

/// What happened to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAction {
    Login,
    Logout,
    /// Somebody ended it in another way than its own logout, such as with a new password.
    End,
    /// The failed logins at one account passed their count of an hour. The server writes it, at most
    /// once an hour for an account, because the row of each failure would let a stranger fill the
    /// disk.
    Guessed,
    /// The wrong codes of the second factor of one account since its last good one reached the count of the
    /// alarm. The server writes it, once until the next good code.
    CodesGuessed,
}

impl SessionAction {
    pub const ALL: [Self; 5] = [
        Self::Login,
        Self::Logout,
        Self::End,
        Self::Guessed,
        Self::CodesGuessed,
    ];

    /// The word that the ledger holds.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Logout => "logout",
            Self::End => "end-session",
            Self::Guessed => "login-guessed",
            Self::CodesGuessed => "codes-guessed",
        }
    }
}

/// A row of the ledger of the sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAct {
    pub seq: i64,
    pub at: UnixSeconds,
    /// The word of the row, which a later build can have written.
    pub action: String,
    /// The identifier of the account whose session it was.
    pub account: String,
    /// The public identifier of the session that ended.
    pub detail: Option<String>,
    pub actor: String,
    pub actor_name: String,
    /// `None` for a word that this build does not know.
    pub how: Option<WayIn>,
    pub credential: Option<String>,
    pub client: Option<IpAddr>,
}

fn actor_fits(by: &Acting) -> Result<(), StoreError> {
    short_enough("actor", by.id())?;
    short_enough("actor_name", by.name())?;
    by.credential()
        .map_or(Ok(()), |credential| short_enough("credential", credential))
}

/// The account of a session, with that session: who logs in and who logs out. An account of an older
/// archive can have a longer name than a row holds, so the name is cut, and the identifier never is.
pub(super) fn own(account: &str, name: &str, session: &str, client: Option<IpAddr>) -> Acting {
    let name = crate::control::truncated(name, super::MAX_TEXT);
    Acting::session(account, name, session, client)
}

/// Write one row, inside the write of its act.
pub(super) fn write_act(
    transaction: &Transaction<'_>,
    at: UnixSeconds,
    by: &Acting,
    action: SessionAction,
    account: &str,
    detail: &str,
) -> Result<(), StoreError> {
    actor_fits(by)?;
    short_enough("account", account)?;
    short_enough("detail", detail)?;
    transaction
        .execute(
            "INSERT INTO session_acts
                 (at, action, object, detail, actor, actor_name, how, credential, client)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                at.value(),
                action.label(),
                account,
                detail,
                by.id(),
                by.name(),
                by.how().label(),
                by.credential(),
                by.client().map(|client| client.to_string()),
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("recording an act of a session", &error))
}

/// End every session of `account` and write a row for each that still counted at `now`, inside the
/// write that ends them. A session that ran out before ended by itself. It gives the count of the rows.
pub(super) fn end_sessions(
    transaction: &Transaction<'_>,
    account: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    end_other_sessions(transaction, account, None, by, now)
}

/// [`end_sessions`] for the sessions that came through the link `link` to a login provider. One whose login does not
/// count goes with no row and no count. Only a server can ask for this, because it knows whether logins from outside
/// count now. In the store of a command none counts, so a command would name no session here.
pub(super) fn end_sessions_through(
    transaction: &Transaction<'_>,
    account: &str,
    link: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let of = ("identity =", Some(link));
    let counted = session_counts("sessions");
    end_where(transaction, account, of, &counted, by, now)
}

/// [`end_sessions`] for every session but `keep`. A session of a login provider has its row by its time alone: a command
/// ends sessions too, and its store does not know whether the server takes their login.
pub(super) fn end_other_sessions(
    transaction: &Transaction<'_>,
    account: &str,
    keep: Option<&str>,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    end_where(transaction, account, ("id IS NOT", keep), "TRUE", by, now)
}

/// [`end_sessions`] for the sessions where `test`, text of this file, holds for `value`. Each of them goes. The history
/// and the count have those that did not run out and for which `counted`, a condition in SQL, holds.
fn end_where(
    transaction: &Transaction<'_>,
    account: &str,
    (test, value): (&str, Option<&str>),
    counted: &str,
    by: &Acting,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    actor_fits(by)?;
    let ended = transaction
        .execute(
            &format!(
                "INSERT INTO session_acts
                 (at, action, object, detail, actor, actor_name, how, credential, client)
             SELECT ?1, ?2, account, id, ?4, ?5, ?6, ?7, ?8
             FROM sessions WHERE account = ?3 AND {test} ?9 AND expires_at > ?1 AND {counted}
             ORDER BY created_at, id"
            ),
            params![
                now.value(),
                SessionAction::End.label(),
                account,
                by.id(),
                by.name(),
                by.how().label(),
                by.credential(),
                by.client().map(|client| client.to_string()),
                value,
            ],
        )
        .map_err(|error| StoreError::failed("recording the end of the sessions", &error))?;
    transaction
        .execute(
            &format!("DELETE FROM sessions WHERE account = ?1 AND {test} ?2"),
            params![account, value],
        )
        .map(|_| ended)
        .map_err(|error| StoreError::failed("ending an account's sessions", &error))
}

impl AuthStore {
    /// End one session by its own logout, which came from `client`. The row names the account of the
    /// session that went, so no caller can name another. `false` means there was no such session, and
    /// then there is no row: a new password can end it between the check of the request and this.
    pub fn forget_session(
        &self,
        id: &str,
        client: Option<IpAddr>,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        self.write(
            |transaction| {
                let account: Option<String> = transaction
                    .query_row(
                        "DELETE FROM sessions WHERE id = ?1 RETURNING account",
                        params![id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|error| StoreError::failed("ending a session", &error))?;
                let Some(account) = account else {
                    return Ok(false);
                };
                let name: String = transaction
                    .query_row(
                        "SELECT name FROM accounts WHERE id = ?1",
                        params![account],
                        |row| row.get(0),
                    )
                    .map_err(|error| StoreError::failed("reading an account", &error))?;
                let by = own(&account, &name, id, client);
                write_act(transaction, now, &by, SessionAction::Logout, &account, id)?;
                Ok(true)
            },
            |removed| *removed,
        )
    }

    /// Record that `failures` logins at the account `id` failed in the last hour. `false` means that
    /// the account is gone, and then there is no row.
    pub fn login_guessed(
        &self,
        id: &str,
        failures: u32,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        let detail = format!("{failures} failed logins in an hour");
        self.guessed(SessionAction::Guessed, id, &detail, now)
    }

    /// Record that `wrong` codes at the second factor of the account `id` were wrong since the last good one.
    /// `false` means that the account is gone, and then there is no row.
    pub fn codes_guessed(
        &self,
        id: &str,
        wrong: u32,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        let detail = format!("{wrong} wrong codes since the last good one");
        self.guessed(SessionAction::CodesGuessed, id, &detail, now)
    }

    /// The row of an alarm of the server about the account `id`, where the account is there.
    fn guessed(
        &self,
        action: SessionAction,
        id: &str,
        detail: &str,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        self.write(
            |transaction| {
                let stands: bool = transaction
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = ?1)",
                        params![id],
                        |row| row.get(0),
                    )
                    .map_err(|error| StoreError::failed("reading an account", &error))?;
                if stands {
                    write_act(transaction, now, &Acting::server(), action, id, detail)?;
                }
                Ok(stands)
            },
            |recorded| *recorded,
        )
    }

    /// Whether an act of a session is from before `before`, or an account has more than its bound.
    pub fn session_acts_due(&self, before: UnixSeconds) -> Result<bool, StoreError> {
        let most = i64::try_from(SESSION_ACTS_OF_AN_ACCOUNT).unwrap_or(i64::MAX);
        self.locked()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM session_acts WHERE at < ?1)
                     OR EXISTS (SELECT 1 FROM session_acts GROUP BY object HAVING count(*) > ?2)",
                params![before.value(), most],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("looking for old acts of the sessions", &error))
    }

    /// Delete the acts of the sessions from before `before`, then those past the bound of their account,
    /// the oldest first, at most a batch in all: how many went for each reason.
    pub fn clean_session_acts(&self, before: UnixSeconds) -> Result<(usize, usize), StoreError> {
        let failed = |error| StoreError::failed("deleting the old acts of the sessions", &error);
        let count = |rows: usize| i64::try_from(rows).unwrap_or(i64::MAX);
        self.write(
            |transaction| {
                let old = transaction
                    .execute(
                        "DELETE FROM session_acts WHERE seq IN
                           (SELECT seq FROM session_acts WHERE at < ?1 ORDER BY at, seq LIMIT ?2)",
                        params![before.value(), count(CLEAN_BATCH)],
                    )
                    .map_err(failed)?;
                if old >= CLEAN_BATCH {
                    return Ok((old, 0));
                }
                let full: Vec<(String, i64)> = transaction
                    .prepare(
                        "SELECT object, count(*) FROM session_acts GROUP BY object
                         HAVING count(*) > ?1 ORDER BY object",
                    )
                    .map_err(failed)?
                    .query_map(params![count(SESSION_ACTS_OF_AN_ACCOUNT)], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .map_err(failed)?
                    .collect::<Result<_, _>>()
                    .map_err(failed)?;
                let mut extra = 0;
                for (account, rows) in full {
                    let left = count(CLEAN_BATCH.saturating_sub(old + extra));
                    let past = rows.saturating_sub(count(SESSION_ACTS_OF_AN_ACCOUNT));
                    extra += transaction
                        .execute(
                            "DELETE FROM session_acts WHERE seq IN
                               (SELECT seq FROM session_acts WHERE object = ?1 ORDER BY seq LIMIT ?2)",
                            params![account, past.min(left)],
                        )
                        .map_err(failed)?;
                }
                Ok((old, extra))
            },
            |(old, extra)| old + extra > 0,
        )
    }

    /// The acts of the sessions, newest first, at most `limit`.
    pub fn session_acts(&self, limit: usize) -> Result<Vec<SessionAct>, StoreError> {
        self.session_acts_page(None, limit)
    }

    /// The acts of the sessions before the row `before`, the newest write first, at most `limit`.
    pub fn session_acts_page(
        &self,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<SessionAct>, StoreError> {
        let failed = |error| StoreError::failed("reading the acts of the sessions", &error);
        let limit = i64::try_from(limit.min(crate::control::MAX_AUDIT_ROWS)).unwrap_or(i64::MAX);
        let connection = self.locked();
        let mut statement = connection
            .prepare(
                "SELECT seq, at, action, object, detail, actor, actor_name, how, credential, client
                 FROM session_acts WHERE seq < ?1 ORDER BY seq DESC LIMIT ?2",
            )
            .map_err(failed)?;
        let rows = statement
            .query_map(
                rusqlite::params![before.unwrap_or(i64::MAX), limit],
                |row| {
                    let how: String = row.get(7)?;
                    let client: Option<String> = row.get(9)?;
                    Ok(SessionAct {
                        seq: row.get(0)?,
                        at: UnixSeconds::new(row.get(1)?),
                        action: row.get(2)?,
                        account: row.get(3)?,
                        detail: row.get(4)?,
                        actor: row.get(5)?,
                        actor_name: row.get(6)?,
                        how: WayIn::from_label(&how),
                        credential: row.get(8)?,
                        client: client.and_then(|text| text.parse().ok()),
                    })
                },
            )
            .map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)
    }
}
