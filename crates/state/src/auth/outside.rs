//! What a login from outside leaves in the part `auth`: the mark of the settings of the provider, who a person of a
//! provider is here, which group of a provider gives which group of this server, and who came with which group.
//!
//! These rows give rights only through the rules of [`live`]. An administrator writes the lines of the map ([`map`]) and
//! takes a link away ([`links`]). A login writes the link and the memberships ([`login`]). Nothing in this build writes the
//! settings.
//!
//! A group that a person has by hand is a row of `group_members`, and one that a provider gave is a row of
//! `outside_members`. So a login that takes the groups of a provider away never takes one that somebody gave
//! by hand.

use rusqlite::{Connection, OptionalExtension as _};

use super::groups::MAX_GROUPS_OF_ACCOUNT;

pub(super) mod links;
pub(super) mod live;
pub(super) mod login;
pub(super) mod map;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The version of the part that has the four tables of this file. An older part has none of them.
pub(crate) const SINCE: u32 = 10;

/// The migration to [`SINCE`]. It makes four empty tables and touches no row.
///
/// The checks hold for each copy of the part too, so an archive from outside brings no other shape. SQLite ends a
/// text at a NUL in `length`, so each text is counted in octets.
pub(super) const MIGRATION: &str = "
    -- The settings of the provider that a login of now belongs to. One row, or none before the first start with it.
    CREATE TABLE sign_in_state (
        one            INTEGER PRIMARY KEY CHECK (one = 1),
        -- 16 random bytes, new where the settings changed. Null while they change, and after a restore.
        mark           BLOB    CHECK (length(mark) = 16),
        -- The SHA-256 of the settings that the mark stands for.
        settings       BLOB    NOT NULL CHECK (length(settings) = 32),
        -- When the file of the client secret was written and when its inode changed, in nanoseconds.
        secret_at      INTEGER,
        secret_changed INTEGER,
        -- The issuer that counts. Null while the provider is off.
        issuer         TEXT    CHECK (length(CAST(issuer AS BLOB)) BETWEEN 1 AND 2048),
        -- How many days a login from outside gives rights.
        login_days     INTEGER NOT NULL CHECK (login_days BETWEEN 1 AND 365),
        CHECK ((secret_at IS NULL) = (secret_changed IS NULL))
    ) STRICT;

    -- Who a person of a provider is here.
    CREATE TABLE outside_identities (
        -- Random, so that the id of a link that went never names another person.
        id       TEXT    PRIMARY KEY NOT NULL CHECK (length(CAST(id AS BLOB)) BETWEEN 1 AND 64),
        source   TEXT    NOT NULL CHECK (source IN ('oidc', 'ldap')),
        issuer   TEXT    NOT NULL CHECK (length(CAST(issuer AS BLOB)) BETWEEN 1 AND 2048),
        subject  TEXT    NOT NULL CHECK (length(CAST(subject AS BLOB)) BETWEEN 1 AND 255),
        account  TEXT    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        -- When the provider last let the person in. Null where it said no since then.
        login_at INTEGER,
        -- The number of the newest answer of the provider about this person. The bound leaves room for the next one.
        answer   INTEGER NOT NULL CHECK (answer BETWEEN 0 AND 9007199254740991),
        UNIQUE (source, issuer, subject),
        UNIQUE (account, source, issuer)
    ) STRICT;

    -- Which group of a provider gives which group of this server.
    CREATE TABLE group_map (
        id            INTEGER PRIMARY KEY,
        source        TEXT    NOT NULL CHECK (source IN ('oidc', 'ldap')),
        issuer        TEXT    NOT NULL CHECK (length(CAST(issuer AS BLOB)) BETWEEN 1 AND 2048),
        remote        TEXT    NOT NULL CHECK (length(CAST(remote AS BLOB)) BETWEEN 1 AND 1024),
        account_group TEXT    NOT NULL REFERENCES account_groups (id) ON DELETE CASCADE,
        UNIQUE (source, issuer, remote, account_group)
    ) STRICT;
    CREATE INDEX group_map_by_group ON group_map (account_group);

    -- By which lines of the map a person came at the last login.
    CREATE TABLE outside_members (
        identity TEXT    NOT NULL REFERENCES outside_identities (id) ON DELETE CASCADE,
        map_line INTEGER NOT NULL REFERENCES group_map (id) ON DELETE CASCADE,
        PRIMARY KEY (identity, map_line)
    ) STRICT;
    CREATE INDEX outside_members_by_line ON outside_members (map_line);
";

/// The kind of a login provider that a map and a mark are for: OpenID Connect.
const SOURCE: &str = "oidc";

/// The most lines of the map for one issuer.
pub const MAX_LINES_OF_ISSUER: usize = 256;

/// The most issuers with lines of the map: the provider of now, the one that somebody prepares, and those of before.
pub const MAX_ISSUERS_WITH_LINES: usize = 16;

/// The most links of one account, each to another provider. One for the provider of now, one for a directory, and the
/// rest for providers of before. Each request of the account reads the memberships of all of them, so this and the
/// lines of an issuer bound that read.
const MAX_LINKS_OF_ACCOUNT: usize = 8;

/// Empty the mark in the build of a restore on `connection`. The settings that a restore brings are not the ones
/// that the mark stands for, so no session and no login of before counts until a start compares them.
///
/// The numbers of the answers start again at zero. They order the logins on their way, and none lives over a restore. A
/// number of an archive can be the highest one that the table takes, and then no login after it gets one.
pub(crate) fn end_mark(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "UPDATE main.sign_in_state SET mark = NULL;
         UPDATE main.outside_identities SET answer = 0;",
    )
}

/// What the copy of the part in `schema` holds that no write of this store makes, or `None`: a row that names
/// something that is not there, a line that gives a group to a person of another provider, or too many lines, links
/// or groups. For a copy, whose source comes from outside or is damaged. `schema` is a plain name that the caller
/// names, never a text of a file.
pub(crate) fn not_of_this_store(
    connection: &Connection,
    schema: &str,
) -> rusqlite::Result<Option<String>> {
    for (table, what) in [
        ("outside_identities", "an account"),
        ("group_map", "a group"),
        ("outside_members", "a person or a line of the map"),
    ] {
        let orphan = connection
            .query_row(
                &format!("PRAGMA \"{schema}\".foreign_key_check({table})"),
                [],
                |_| Ok(()),
            )
            .optional()?;
        if orphan.is_some() {
            return Ok(Some(format!(
                "a row of {table} names {what} that is not there"
            )));
        }
    }
    let crossed: bool = connection.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM \"{schema}\".outside_members AS held
             JOIN \"{schema}\".outside_identities AS person ON person.id = held.identity
             JOIN \"{schema}\".group_map AS line ON line.id = held.map_line
             WHERE person.source <> line.source OR person.issuer <> line.issuer)"
        ),
        [],
        |row| row.get(0),
    )?;
    if crossed {
        return Ok(Some(String::from(
            "a row of outside_members gives a person a line of another provider",
        )));
    }
    for (what, bound, query) in [
        (
            "lines of the map for one provider",
            MAX_LINES_OF_ISSUER,
            format!(
                "SELECT coalesce(max(held), 0) FROM (SELECT count(*) AS held
                 FROM \"{schema}\".group_map GROUP BY source, issuer)"
            ),
        ),
        (
            "login providers with lines of the map",
            MAX_ISSUERS_WITH_LINES,
            format!(
                "SELECT coalesce(max(held), 0) FROM (SELECT count(DISTINCT issuer) AS held
                 FROM \"{schema}\".group_map GROUP BY source)"
            ),
        ),
        (
            "links of one account to login providers",
            MAX_LINKS_OF_ACCOUNT,
            format!(
                "SELECT coalesce(max(held), 0) FROM (SELECT count(*) AS held
                 FROM \"{schema}\".outside_identities GROUP BY account)"
            ),
        ),
        // The union keeps each pair once, so a group that came in two ways is one group.
        (
            "groups of one account",
            MAX_GROUPS_OF_ACCOUNT,
            format!(
                "SELECT coalesce(max(held), 0)
                 FROM (SELECT count(*) AS held FROM ({}) GROUP BY account)",
                live::held_groups(schema)
            ),
        ),
    ] {
        let held: usize = connection.query_row(&query, [], |row| row.get(0))?;
        if held > bound {
            return Ok(Some(format!(
                "it holds {held} {what}, and {bound} is the most"
            )));
        }
    }
    Ok(None)
}
