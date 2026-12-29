//! When a login from outside counts: for a right, for a session and for the question who can administer.
//!
//! Each rule here is one text of SQL, which every read of it takes. So a request, the last write of a change and the
//! setup token never judge one person by two rules.
//!
//! The rules ask a switch in memory first, through a function of the connection. It is off when the store opens. So
//! a build that did not compare the settings of the provider yet, and a command on the host, count nothing from
//! outside. A connection without the function fails the read and gives no right.

use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, params, params_from_iter};
use tadoru_core::UnixSeconds;

use super::super::{account_managers, placeholders};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(in crate::auth::outside) mod tests;

/// The function of the connection that says whether the switch is on.
const COUNTS: &str = "tadoru_outside_counts";

/// How far the time of a login can be ahead of the clock, in seconds. A clock that a time client moved back a little
/// takes no right away.
const AHEAD: i64 = 5 * 60;

/// Say on `connection` whether the logins from outside count at all. The open of the store says no, and in this build
/// only a test says yes. The answer stands until the next call, so it never changes inside a transaction.
pub(in crate::auth) fn count_on(connection: &Connection, counts: bool) -> rusqlite::Result<()> {
    // Only a statement of this store can call it, never a trigger or a view of a file.
    connection.create_scalar_function(
        COUNTS,
        0,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DIRECTONLY,
        move |_| Ok(counts),
    )
}

/// The rule of a live identity, for the row `person` of `outside_identities` at the time `now`, a parameter of the
/// statement. The provider is the one that counts, and the person logged in there within its days. The mark is not
/// asked: a change of the settings ends the sessions, and the next login brings the person back.
///
/// The row of the settings is of the OpenID Connect provider, so no person of another kind of source counts.
fn live(now: &str) -> String {
    format!(
        "({COUNTS}() AND person.source = 'oidc' AND EXISTS (
             SELECT 1 FROM sign_in_state AS settings
             WHERE settings.issuer = person.issuer
               AND person.login_at > {now} - settings.login_days * 86400
               AND person.login_at <= {now} + {AHEAD}))"
    )
}

/// The groups that give the account `?1` its rights at the time `?2`: those by hand, and those of its live
/// identities, each once. A membership whose line of the map is gone gives a null, which no group has.
pub(in crate::auth) fn live_groups() -> String {
    format!(
        "SELECT account_group FROM group_members WHERE account = ?1
         UNION
         SELECT line.account_group FROM outside_identities AS person
         JOIN outside_members AS held ON held.identity = person.id
         LEFT JOIN group_map AS line ON line.id = held.map_line
         WHERE person.account = ?1 AND {}",
        live("?2")
    )
}

/// Each account with each group that it has in the database `schema`, once: by hand or from outside, live or not. An
/// identity that is not live counts, because the next login makes it live again.
pub(in crate::auth) fn held_groups(schema: &str) -> String {
    format!(
        "SELECT account, account_group FROM \"{schema}\".group_members
         UNION
         SELECT person.account, line.account_group
         FROM \"{schema}\".outside_identities AS person
         JOIN \"{schema}\".outside_members AS held ON held.identity = person.id
         JOIN \"{schema}\".group_map AS line ON line.id = held.map_line"
    )
}

/// The rule of a session that counts, for the row `held` of `sessions`. A session of a password always counts here.
/// One of a provider counts while the mark of its login is the mark of now and its identity is one of its account.
pub(in crate::auth) fn session_counts(held: &str) -> String {
    format!(
        "({held}.through IS NULL OR ({COUNTS}()
             AND {held}.through = (SELECT mark FROM sign_in_state)
             AND EXISTS (SELECT 1 FROM outside_identities AS person
                         WHERE person.id = {held}.identity AND person.account = {held}.account)))"
    )
}

/// Whether the settings of the provider still are those of the login that began with `mark`, and `issuer` is the provider
/// that counts. It is no while they change, and while the switch is off.
pub(in crate::auth::outside) fn settings_hold(
    connection: &Connection,
    mark: &[u8; 16],
    issuer: &str,
) -> Result<bool, StoreError> {
    connection
        .query_row(
            &format!(
                "SELECT {COUNTS}() AND EXISTS (SELECT 1 FROM sign_in_state WHERE mark = ?1 AND issuer = ?2)"
            ),
            params![mark, issuer],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the mark of the sign-in", &error))
}

/// Whether an administrator can log in, as far as this server knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum AdministratorLogin {
    /// One can, with a password or through the login provider.
    Can,
    /// None has a password, and one has a link to a login provider that this server cannot judge now: it did not
    /// compare the settings of the provider yet, a change of them is on its way, or the clock is behind the last login.
    NotKnown,
    /// None can.
    Cannot,
}

/// What the logins from outside say about an administrator who has no password, at `now`. The account is on and has
/// the role of its own: somebody else can take a group away, and the server then has nobody.
///
/// A closed switch and an empty mark come before the live login. While a change of the settings runs, nobody can log in
/// there, and the token must not go for a login that the change can end.
pub(in crate::auth) fn administrator_from_outside(
    connection: &Connection,
    now: UnixSeconds,
) -> Result<AdministratorLogin, StoreError> {
    let managers = account_managers();
    let query = format!(
        "SELECT coalesce(max(CASE
             WHEN NOT {COUNTS}() OR NOT EXISTS (SELECT 1 FROM sign_in_state WHERE mark IS NOT NULL) THEN 1
             WHEN {live} THEN 2
             WHEN person.source = 'oidc' AND person.login_at > ?1 + {AHEAD}
                  AND person.issuer = (SELECT issuer FROM sign_in_state) THEN 1
             ELSE 0 END), 0)
         FROM outside_identities AS person JOIN accounts ON accounts.id = person.account
         WHERE accounts.disabled_at IS NULL AND accounts.role IN ({roles})",
        live = live("?1"),
        roles = placeholders(managers.len(), 2),
    );
    let values = std::iter::once(rusqlite::types::Value::from(now.value()))
        .chain(managers.into_iter().map(|role| role.to_string().into()));
    let answer: i64 = connection
        .query_row(&query, params_from_iter(values), |row| row.get(0))
        .map_err(|error| StoreError::failed("looking for an administrator", &error))?;
    Ok(match answer {
        2 => AdministratorLogin::Can,
        1 => AdministratorLogin::NotKnown,
        _ => AdministratorLogin::Cannot,
    })
}
