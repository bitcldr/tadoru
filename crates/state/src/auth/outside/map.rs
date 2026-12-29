//! The map of one login provider: which group of the provider gives which group of this server.
//!
//! A line can give the role `admin` to people whom nobody here named, so each change of the map takes the proof of an
//! administrator. A change also names the version of the lines that its caller read. Otherwise a page that stood open
//! brings back a line that another administrator removed.

use std::collections::{BTreeMap, BTreeSet};

use ring::digest;
use rusqlite::{Connection, Transaction, params};
use tadoru_core::{Acting, UnixSeconds};

use super::super::groups::{Holder, gives_admin, name_of, snapshot};
use super::super::{AccountAction, AuthStore, MAX_TEXT, PasswordWrite, PersonProved, write_change};
use super::{MAX_ISSUERS_WITH_LINES, MAX_LINES_OF_ISSUER, SOURCE};
use crate::error::StoreError;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most octets of the name of a group at the provider, as the table has it.
const MAX_REMOTE: usize = 1024;

/// The most octets of an issuer, as the table has it.
const MAX_ISSUER: usize = 2048;

/// The most octets of an issuer in a row of the history. The name of the group has the rest of the text.
const ISSUER_IN_HISTORY: usize = 500;

/// A line of the map as a caller asks for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MapLine {
    /// The name of the group at the provider, which is compared octet by octet.
    pub remote: String,
    /// The id of the group of this server.
    pub group: String,
}

/// The map of one issuer at one moment, as a digest of its lines and of the newest change of a map. So the version of
/// a map that somebody changed never comes back, also where its lines do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapVersion(pub [u8; 32]);

/// A line of the map as a read found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedLine {
    pub line: MapLine,
    /// The name of the group of this server.
    pub name: String,
    /// Whether that group makes its members administrators. A role that this build does not know counts as one.
    pub gives_admin: bool,
}

/// The map of one issuer, as one read found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMap {
    /// In the order of the numbers of the lines.
    pub lines: Vec<MappedLine>,
    pub version: MapVersion,
}

/// What a change of the map did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum MapSet {
    /// The map of the issuer is the new one, which the same transaction read.
    Applied {
        added: usize,
        removed: usize,
        map: GroupMap,
    },
    /// A map changed since the caller read it, or a group of a line now gives something else than the caller saw.
    /// Nothing changed, and the proof is as it was.
    Moved,
    /// No group of this server has this id. Nothing changed.
    MissingGroup(String),
    /// More lines than an issuer can have. Nothing changed.
    TooMany,
    /// The issuer has no line, and as many others have lines as there can be. Nothing changed.
    TooManyIssuers,
    /// The proof does not hold any more, or the person is no administrator. Nothing changed.
    Refused(PasswordWrite),
}

/// A line of the table with its number.
struct Stored {
    id: i64,
    line: MapLine,
    name: String,
}

impl AuthStore {
    /// The map of `issuer`. One that has no line gives an empty map, which has a version too.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn group_map(&self, issuer: &str) -> Result<GroupMap, StoreError> {
        self.group_map_with(issuer, || {})
    }

    /// [`AuthStore::group_map`], with a call between its two reads.
    fn group_map_with(&self, issuer: &str, between: impl FnOnce()) -> Result<GroupMap, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        let stored = lines_of(&snapshot, issuer)?;
        between();
        shown(&snapshot, issuer, newest_change(&snapshot)?, stored)
    }

    /// The map of each issuer that has a line, by issuer, and the ones of `also`, which can have none. All of them are
    /// of one moment.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn group_maps(
        &self,
        also: impl IntoIterator<Item = String>,
    ) -> Result<BTreeMap<String, GroupMap>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        let newest = newest_change(&snapshot)?;
        let mut issuers = issuers_of(&snapshot)?;
        issuers.extend(also);
        issuers
            .into_iter()
            .map(|issuer| {
                let stored = lines_of(&snapshot, &issuer)?;
                let map = shown(&snapshot, &issuer, newest, stored)?;
                Ok((issuer, map))
            })
            .collect()
    }

    /// Make `new` the map of `issuer`, for the administrator behind `proved`, where no map changed since the read of
    /// `read`. Each line comes with whether its group made an administrator where the caller saw it, so nobody gives
    /// that role by a line that looked harmless. The lines of another issuer stay. A line that is in both keeps its
    /// number and the people who came by it. One that goes takes its memberships with it. Nobody gets a group before
    /// the next login. Each line that came or went has its row in the history of its group.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for an issuer or a name that the table does not take, and the errors of the store.
    pub fn set_group_map(
        &self,
        issuer: &str,
        new: &BTreeMap<MapLine, bool>,
        read: MapVersion,
        proved: &PersonProved,
        by: &Acting,
        clock: impl Fn() -> UnixSeconds,
    ) -> Result<MapSet, StoreError> {
        fits("the issuer", issuer, MAX_ISSUER)?;
        for line in new.keys() {
            fits(
                "the name of a group at the provider",
                &line.remote,
                MAX_REMOTE,
            )?;
        }
        if new.len() > MAX_LINES_OF_ISSUER {
            return Ok(MapSet::TooMany);
        }
        self.write_proved(
            |transaction| {
                let now = clock();
                let stored = lines_of(transaction, issuer)?;
                if version_of(issuer, newest_change(transaction)?, &stored) != read {
                    return Ok(MapSet::Moved);
                }
                for (line, seen) in new {
                    if name_of(transaction, Holder::Group(&line.group))?.is_none() {
                        return Ok(MapSet::MissingGroup(line.group.clone()));
                    }
                    if gives_admin(transaction, &line.group)? != *seen {
                        return Ok(MapSet::Moved);
                    }
                }
                let comes = stored.is_empty() && !new.is_empty();
                if comes && issuers_of(transaction)?.len() >= MAX_ISSUERS_WITH_LINES {
                    return Ok(MapSet::TooManyIssuers);
                }
                let spent = proved.spend_as_admin(transaction, now)?;
                if !spent.is_done() {
                    return Ok(MapSet::Refused(spent));
                }
                let new = new.keys().collect();
                changed(transaction, issuer, (&new, &stored), by, now)
            },
            |set| matches!(set, MapSet::Applied { .. }),
            |_| false,
        )
    }
}

/// The write of [`AuthStore::set_group_map`] after its proof.
fn changed(
    transaction: &Transaction<'_>,
    issuer: &str,
    (new, stored): (&BTreeSet<&MapLine>, &[Stored]),
    by: &Acting,
    now: UnixSeconds,
) -> Result<MapSet, StoreError> {
    let failed = |error| StoreError::failed("changing the map of the groups", &error);
    let row = |action, line: &MapLine, name: &str| {
        let detail = in_history(issuer, &line.remote);
        write_change(
            transaction,
            now,
            by,
            action,
            (&line.group, name),
            Some(&detail),
        )
    };
    let gone: Vec<&Stored> = stored
        .iter()
        .filter(|stored| !new.contains(&&stored.line))
        .collect();
    for stored in &gone {
        transaction
            .execute("DELETE FROM group_map WHERE id = ?1", [stored.id])
            .map_err(failed)?;
        row(AccountAction::GroupUnmap, &stored.line, &stored.name)?;
    }
    let old: BTreeSet<&MapLine> = stored.iter().map(|stored| &stored.line).collect();
    let mut added = 0;
    for line in new.difference(&old) {
        let Some(name) = name_of(transaction, Holder::Group(&line.group))? else {
            return Ok(MapSet::MissingGroup(line.group.clone()));
        };
        transaction
            .execute(
                "INSERT INTO group_map (source, issuer, remote, account_group) VALUES (?1, ?2, ?3, ?4)",
                params![SOURCE, issuer, line.remote, line.group],
            )
            .map_err(failed)?;
        row(AccountAction::GroupMap, line, &name)?;
        added += 1;
    }
    let newest = newest_change(transaction)?;
    Ok(MapSet::Applied {
        added,
        removed: gone.len(),
        map: shown(transaction, issuer, newest, lines_of(transaction, issuer)?)?,
    })
}

/// The map that `stored` makes, with what each group gives now.
fn shown(
    connection: &Connection,
    issuer: &str,
    newest: i64,
    stored: Vec<Stored>,
) -> Result<GroupMap, StoreError> {
    let version = version_of(issuer, newest, &stored);
    let lines = stored.into_iter().map(|stored| {
        Ok(MappedLine {
            gives_admin: gives_admin(connection, &stored.line.group)?,
            line: stored.line,
            name: stored.name,
        })
    });
    Ok(GroupMap {
        lines: lines.collect::<Result<_, StoreError>>()?,
        version,
    })
}

/// The issuers that have a line.
fn issuers_of(connection: &Connection) -> Result<BTreeSet<String>, StoreError> {
    let failed = |error| StoreError::failed("reading the providers of the map", &error);
    connection
        .prepare("SELECT DISTINCT issuer FROM group_map WHERE source = ?1")
        .map_err(failed)?
        .query_map([SOURCE], |row| row.get(0))
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)
}

/// The lines of `issuer`, in the order of their numbers.
fn lines_of(connection: &Connection, issuer: &str) -> Result<Vec<Stored>, StoreError> {
    let failed = |error| StoreError::failed("reading the map of the groups", &error);
    connection
        .prepare(
            "SELECT line.id, line.remote, line.account_group, account_groups.name FROM group_map AS line
             JOIN account_groups ON account_groups.id = line.account_group
             WHERE line.source = ?1 AND line.issuer = ?2 ORDER BY line.id",
        )
        .map_err(failed)?
        .query_map([SOURCE, issuer], |row| {
            Ok(Stored {
                id: row.get(0)?,
                line: MapLine {
                    remote: row.get(1)?,
                    group: row.get(2)?,
                },
                name: row.get(3)?,
            })
        })
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)
}

/// The number of the newest row of the history about a map, of any issuer, and 0 where there is none: a line that came
/// or went, or a group that was deleted, which takes its lines with it. No code deletes a row, and each copy of the file
/// keeps its number. The lines alone say too little: those that an administrator took away can come back with their
/// numbers, and then a repeat of an older request passes.
fn newest_change(connection: &Connection) -> Result<i64, StoreError> {
    connection
        .query_row(
            "SELECT coalesce(max(rowid), 0) FROM account_changes WHERE action IN (?1, ?2, ?3)",
            [
                AccountAction::GroupMap.label(),
                AccountAction::GroupUnmap.label(),
                AccountAction::GroupDelete.label(),
            ],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the newest change of a map", &error))
}

/// The SHA-256 of `newest` and the lines of `issuer`. Each field has its length before it, so no two maps give one
/// text. The name of a group of this server is not in it: the line names the group by its id.
fn version_of(issuer: &str, newest: i64, stored: &[Stored]) -> MapVersion {
    let mut context = digest::Context::new(&digest::SHA256);
    let mut field = |octets: &[u8]| {
        context.update(&(octets.len() as u64).to_be_bytes());
        context.update(octets);
    };
    field(SOURCE.as_bytes());
    field(issuer.as_bytes());
    field(&newest.to_be_bytes());
    for stored in stored {
        field(&stored.id.to_be_bytes());
        field(stored.line.remote.as_bytes());
        field(stored.line.group.as_bytes());
    }
    let mut version = [0; 32];
    version.copy_from_slice(context.finish().as_ref());
    MapVersion(version)
}

/// Refuse a text that is empty or longer than its column, with words and not with the error of a constraint.
fn fits(what: &'static str, text: &str, most: usize) -> Result<(), StoreError> {
    match text.len() {
        octets if (1..=most).contains(&octets) => Ok(()),
        octets => Err(StoreError::refused(&format!(
            "{what} has {octets} octets, and it takes 1 to {most}"
        ))),
    }
}

/// The issuer and a name of the provider in one text of the history: an issuer has no space, so the first one ends
/// it. A text past the bound of a row loses its end.
fn in_history(issuer: &str, remote: &str) -> String {
    let issuer = &issuer[..issuer.floor_char_boundary(ISSUER_IN_HISTORY)];
    let rest = MAX_TEXT - issuer.len() - 1;
    format!("{issuer} {}", &remote[..remote.floor_char_boundary(rest)])
}
