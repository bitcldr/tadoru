//! The time that each record of a zone last changed on this node: `record_times.sqlite` (ADR-307,
//! `docs/09-authoritative-zones/07-zone-types.md`, "The time a record last changed").
//!
//! The store is derived state: if it goes, only the times go. A start reads the whole store and
//! checks every value before it gives a row, so a store that fails any check, or holds the schema
//! of a later build, gives no row at all.
//!
//! The checks find every value that breaks a rule. A flipped bit inside a value that still keeps
//! every rule, such as a time, reads as that value: SQLite keeps no checksum of a page, as in every
//! SQLite store of this server.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, params};

use crate::error::StoreError;
use crate::open::{Durability, Migration, flags, open, resolved};

/// The name of the store under the state root.
pub const FILE: &str = "record_times.sqlite";
/// The last second that a time holds, 9999-12-31T23:59:59Z: the range of `zone::Refreshed`.
pub const MAX_TIME: u64 = 253_402_300_799;
/// The largest lifetime of a record (RFC 2181 section 8).
pub const MAX_TTL: u32 = 2_147_483_647;
/// The application id in the header of the store, "TDRT", so a file of another store is damage.
const APPLICATION_ID: i64 = 0x5444_5254;
/// The longest zone id, `zone::ZoneId::MAX`. This crate does not depend on `zone`.
const MAX_ZONE_ID: usize = 40;

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        PRAGMA application_id = 1413763668;
        CREATE TABLE points (
            zone     TEXT PRIMARY KEY NOT NULL
                     CHECK (length(zone) BETWEEN 1 AND 40 AND zone NOT GLOB '*[^a-z0-9-]*'),
            version  BLOB NOT NULL CHECK (length(version) = 16),
            revision INTEGER NOT NULL CHECK (revision >= 0),
            record   BLOB NOT NULL CHECK (length(record) = 32),
            files    BLOB NOT NULL CHECK (length(files) = 32),
            journal  BLOB CHECK (journal IS NULL OR length(journal) = 16),
            sequence INTEGER NOT NULL CHECK (sequence >= 0),
            CHECK (journal IS NOT NULL OR sequence = 0)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE times (
            zone   TEXT NOT NULL REFERENCES points (zone) ON DELETE CASCADE,
            digest BLOB NOT NULL CHECK (length(digest) = 32),
            ttl    INTEGER NOT NULL CHECK (ttl BETWEEN 0 AND 2147483647),
            off    INTEGER NOT NULL CHECK (off IN (0, 1)),
            at     INTEGER NOT NULL CHECK (at BETWEEN 1 AND 253402300799),
            PRIMARY KEY (zone, digest)
        ) STRICT, WITHOUT ROWID;
    ",
}];

const _: () = assert!(APPLICATION_ID == 1_413_763_668);

/// The lifetime, the off flag and the time of one record. Built only by [`Timed::new`], so a row
/// never holds a value that the read of a start refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    ttl: u32,
    off: bool,
    at: u64,
}

impl Timed {
    /// `None` for a lifetime past [`MAX_TTL`], and for a time of 0 or past [`MAX_TIME`].
    pub fn new(ttl: u32, off: bool, at: u64) -> Option<Self> {
        (ttl <= MAX_TTL && (1..=MAX_TIME).contains(&at)).then_some(Self { ttl, off, at })
    }

    pub fn ttl(self) -> u32 {
        self.ttl
    }

    pub fn off(self) -> bool {
        self.off
    }

    pub fn at(self) -> u64 {
        self.at
    }
}

/// One row to set: the digest of the identity of a record, and its values.
pub type TimedRow = ([u8; 32], Timed);

/// Where in the journal the rows of a zone stand: at the files, or at a place of a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimesHead {
    Files,
    Journal { id: [u8; 16], sequence: u64 },
}

/// The point of the times of a zone: the place in its history that its rows match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimesPoint {
    /// The records version of ADR-095 Decision 7.
    pub version: [u8; 16],
    pub revision: u64,
    /// The identity of the record of the revision (ADR-099).
    pub record: [u8; 32],
    /// The digest of the files of the zone in the revision.
    pub files: [u8; 32],
    pub head: TimesHead,
}

/// The point of a zone and its rows, by the digest of the identity of each record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneTimes {
    pub point: TimesPoint,
    pub rows: HashMap<[u8; 32], Timed>,
}

/// What one write does to the rows of a zone, beside the new point.
#[derive(Debug, Clone, Copy)]
pub enum TimesWrite<'a> {
    /// Set each row of `set`, and delete each row of `deleted`.
    Delta {
        set: &'a [TimedRow],
        deleted: &'a [[u8; 32]],
    },
    /// Delete every row of the zone, and set each row of `rows`.
    Whole { rows: &'a [TimedRow] },
}

/// What a start found under the name of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimesFound {
    /// A store that passed every check.
    Read,
    /// No store. The start made an empty store.
    Made,
}

/// The store that a start opened, what it found, and the times of each zone.
#[derive(Debug)]
pub struct TimesStart {
    pub store: RecordTimes,
    pub found: TimesFound,
    pub zones: BTreeMap<String, ZoneTimes>,
}

/// `record_times.sqlite`. Only the command applier writes it.
#[derive(Debug)]
pub struct RecordTimes {
    connection: Mutex<Connection>,
}

impl RecordTimes {
    /// Open the store under `state_root` for a start, and read the times of every zone. A
    /// missing store is made empty.
    ///
    /// # Errors
    ///
    /// A store that fails a check, and one that does not read for a cause outside the file, such
    /// as its permissions or the disk. No row comes from either.
    pub fn open_at_start(state_root: &Path) -> Result<TimesStart, StoreError> {
        let path = state_root.join(FILE);
        if !stands(&path) {
            let store = Self::wrap(open(&path, Durability::Relaxed, MIGRATIONS)?);
            return Ok(TimesStart {
                store,
                found: TimesFound::Made,
                zones: BTreeMap::new(),
            });
        }
        match read_whole(&path) {
            Ok((store, zones)) => Ok(TimesStart {
                store,
                found: TimesFound::Read,
                zones,
            }),
            Err(Unread::Damaged(problem)) => Err(StoreError::Failed {
                operation: "the store of the times of records is damaged",
                problem,
            }),
            Err(Unread::Failed(problem)) => Err(StoreError::Failed {
                operation: "reading the store of the times of records",
                problem,
            }),
        }
    }

    fn wrap(connection: Connection) -> Self {
        Self {
            connection: Mutex::new(connection),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock means a thread panicked holding it, which leaves the database whole.
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Write the rows of one change of `zone` and its new point, in one transaction.
    pub fn write(
        &self,
        zone: &str,
        write: TimesWrite<'_>,
        point: &TimesPoint,
    ) -> Result<(), StoreError> {
        let point = stored_point(zone, point)?;
        let failed = |error: rusqlite::Error| StoreError::failed("writing the times", &error);
        let mut connection = self.lock();
        let transaction = connection.transaction().map_err(failed)?;
        transaction
            .execute(
                // An upsert and not a replace: a replace deletes the point first, and the
                // cascade of the key then deletes every row of the zone.
                "INSERT INTO points (zone, version, revision, record, files, journal, sequence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (zone) DO UPDATE SET version = excluded.version,
                   revision = excluded.revision, record = excluded.record,
                   files = excluded.files, journal = excluded.journal,
                   sequence = excluded.sequence",
                params![zone, point.0, point.1, point.2, point.3, point.4, point.5],
            )
            .map_err(failed)?;
        let (set, deleted): (&[TimedRow], &[[u8; 32]]) = match write {
            TimesWrite::Delta { set, deleted } => (set, deleted),
            TimesWrite::Whole { rows } => {
                transaction
                    .execute("DELETE FROM times WHERE zone = ?1", params![zone])
                    .map_err(failed)?;
                (rows, &[])
            }
        };
        for digest in deleted {
            transaction
                .execute(
                    "DELETE FROM times WHERE zone = ?1 AND digest = ?2",
                    params![zone, digest.as_slice()],
                )
                .map_err(failed)?;
        }
        for (digest, timed) in set {
            transaction
                .execute(
                    "INSERT OR REPLACE INTO times (zone, digest, ttl, off, at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![zone, digest.as_slice(), timed.ttl, timed.off, timed.at],
                )
                .map_err(failed)?;
        }
        transaction.commit().map_err(failed)
    }

    /// Move the point of each zone of `zones` to `revision` and its record, in one statement: the
    /// zones that a generation leaves. A zone with no point is passed over.
    pub fn move_points(
        &self,
        zones: &[&str],
        revision: u64,
        record: [u8; 32],
    ) -> Result<(), StoreError> {
        let revision = stored_number("revision", revision)?;
        let names = serde_json::to_string(zones)
            .map_err(|error| StoreError::failed("listing the zones", &error))?;
        self.lock()
            .execute(
                "UPDATE points SET revision = ?1, record = ?2
                 WHERE zone IN (SELECT value FROM json_each(?3))",
                params![revision, record.as_slice(), names],
            )
            .map(drop)
            .map_err(|error| StoreError::failed("moving the points of the times", &error))
    }

    /// Delete the rows and the point of `zone`.
    pub fn delete_zone(&self, zone: &str) -> Result<(), StoreError> {
        // The rows go with the point, by the cascade of their key.
        self.lock()
            .execute("DELETE FROM points WHERE zone = ?1", params![zone])
            .map(drop)
            .map_err(|error| StoreError::failed("deleting the times of a zone", &error))
    }

    /// Every point and every row, each value checked, or why the store is damaged.
    fn read_all(&self) -> Result<BTreeMap<String, ZoneTimes>, Unread> {
        let mut connection = self.lock();
        let read = connection.transaction().map_err(Unread::of)?;
        let mut zones = BTreeMap::new();
        let mut points = read
            .prepare("SELECT zone, version, revision, record, files, journal, sequence FROM points")
            .map_err(Unread::of)?;
        let mut found = points.query([]).map_err(Unread::of)?;
        while let Some(row) = found.next().map_err(Unread::of)? {
            let (zone, point) =
                point_of(row).map_err(|problem| Unread::Damaged(format!("a point {problem}")))?;
            zones.insert(
                zone,
                ZoneTimes {
                    point,
                    rows: HashMap::new(),
                },
            );
        }
        let mut times = read
            .prepare("SELECT zone, digest, ttl, off, at FROM times")
            .map_err(Unread::of)?;
        let mut found = times.query([]).map_err(Unread::of)?;
        while let Some(row) = found.next().map_err(Unread::of)? {
            let (zone, digest, timed) =
                row_of(row).map_err(|problem| Unread::Damaged(format!("a row {problem}")))?;
            let Some(times) = zones.get_mut(&zone) else {
                return Err(Unread::Damaged(format!(
                    "a row of zone {zone:?} has no point"
                )));
            };
            times.rows.insert(digest, timed);
        }
        Ok(zones)
    }
}

/// The values of a point as the columns store them, or why they do not fit.
type StoredPoint = (Vec<u8>, i64, Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64);

fn stored_point(zone: &str, point: &TimesPoint) -> Result<StoredPoint, StoreError> {
    if !valid_zone(zone) {
        return Err(StoreError::Refused {
            problem: format!("{zone:?} is not the id of a zone"),
        });
    }
    let (journal, sequence) = match point.head {
        TimesHead::Files => (None, 0),
        TimesHead::Journal { id, sequence } => (Some(id.to_vec()), sequence),
    };
    Ok((
        point.version.to_vec(),
        stored_number("revision", point.revision)?,
        point.record.to_vec(),
        point.files.to_vec(),
        journal,
        stored_number("sequence", sequence)?,
    ))
}

fn stored_number(what: &str, number: u64) -> Result<i64, StoreError> {
    i64::try_from(number).map_err(|_| StoreError::Refused {
        problem: format!("the {what} {number} does not fit a column"),
    })
}

/// The rule of `zone::ZoneId`: 1 to 40 bytes of lowercase letters, digits and hyphens.
fn valid_zone(zone: &str) -> bool {
    (1..=MAX_ZONE_ID).contains(&zone.len())
        && zone
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn zone_of(row: &rusqlite::Row<'_>) -> Result<String, String> {
    let zone: String = row.get(0).map_err(|error| error.to_string())?;
    match valid_zone(&zone) {
        true => Ok(zone),
        false => Err(format!("names {zone:?}, which is not the id of a zone")),
    }
}

fn octets<const N: usize>(
    row: &rusqlite::Row<'_>,
    at: usize,
    what: &str,
) -> Result<[u8; N], String> {
    let found: Vec<u8> = row.get(at).map_err(|error| format!("{what}: {error}"))?;
    let length = found.len();
    found
        .try_into()
        .map_err(|_| format!("holds {what} of {length} bytes, not {N}"))
}

fn number(row: &rusqlite::Row<'_>, at: usize, what: &str) -> Result<u64, String> {
    let found: i64 = row.get(at).map_err(|error| format!("{what}: {error}"))?;
    u64::try_from(found).map_err(|_| format!("holds the {what} {found}"))
}

fn point_of(row: &rusqlite::Row<'_>) -> Result<(String, TimesPoint), String> {
    let zone = zone_of(row)?;
    let journal: Option<Vec<u8>> = row.get(5).map_err(|error| format!("journal: {error}"))?;
    let sequence = number(row, 6, "sequence")?;
    let head = match journal {
        None if sequence == 0 => TimesHead::Files,
        None => {
            return Err(format!(
                "of zone {zone} holds the sequence {sequence} with no journal"
            ));
        }
        Some(id) => TimesHead::Journal {
            id: id
                .try_into()
                .map_err(|_| format!("of zone {zone} holds a journal id that is not 16 bytes"))?,
            sequence,
        },
    };
    let point = TimesPoint {
        version: octets(row, 1, "the version")?,
        revision: number(row, 2, "revision")?,
        record: octets(row, 3, "the record")?,
        files: octets(row, 4, "the digest of the files")?,
        head,
    };
    Ok((zone, point))
}

fn row_of(row: &rusqlite::Row<'_>) -> Result<(String, [u8; 32], Timed), String> {
    let zone = zone_of(row)?;
    let digest = octets(row, 1, "the digest")?;
    let ttl = u32::try_from(number(row, 2, "lifetime")?).unwrap_or(u32::MAX);
    let off = match number(row, 3, "off flag")? {
        0 => false,
        1 => true,
        other => return Err(format!("of zone {zone} holds the off flag {other}")),
    };
    let at = number(row, 4, "time")?;
    let timed = Timed::new(ttl, off, at)
        .ok_or_else(|| format!("of zone {zone} holds the lifetime {ttl} and the time {at}"))?;
    Ok((zone, digest, timed))
}

/// Why a store gives no row: a file that fails a check, or a cause outside it.
#[derive(Debug)]
enum Unread {
    /// The file breaks a rule of the store: it is no database of SQLite, its structure fails the
    /// quick check, or its id, its schema or a value is not what this build writes.
    Damaged(String),
    /// A failure that says nothing of the file, such as its permissions, the disk or the memory.
    Failed(String),
}

impl Unread {
    /// An error of SQLite: damage where SQLite reads the file as no database or as corrupt, or
    /// where a value has another type than its column, and a failure otherwise.
    fn of(error: rusqlite::Error) -> Self {
        let damaged = match &error {
            rusqlite::Error::SqliteFailure(failure, _) => matches!(
                failure.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            ),
            rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::IntegralValueOutOfRange(..) => true,
            _ => false,
        };
        match damaged {
            true => Self::Damaged(error.to_string()),
            false => Self::Failed(error.to_string()),
        }
    }
}

/// The store at `path` and its times, where it passes every check, or why it does not. The
/// probe reads with no write of a schema, so a file with no schema is not given one.
fn read_whole(path: &Path) -> Result<(RecordTimes, BTreeMap<String, ZoneTimes>), Unread> {
    {
        let opened = resolved(path).map_err(|error| Unread::Failed(error.to_string()))?;
        let probe =
            Connection::open_with_flags(&opened, flags().difference(OpenFlags::SQLITE_OPEN_CREATE))
                .map_err(Unread::of)?;
        let id: i64 = probe
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(Unread::of)?;
        if id != APPLICATION_ID {
            return Err(Unread::Damaged(format!("its application id is {id}")));
        }
        // The id is that of this store, so a schema version that does not read, such as a
        // missing table, is damage.
        let version: i64 = probe
            .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                row.get(0)
            })
            .map_err(|error| match &error {
                // SQLITE_ERROR at a prepare is no such table or column: the schema of this store
                // is missing or malformed, which is damage. An error of the disk stays a failure.
                rusqlite::Error::SqliteFailure(failure, _)
                    if failure.code == rusqlite::ErrorCode::Unknown =>
                {
                    Unread::Damaged(format!("its schema version does not read: {error}"))
                }
                _ => Unread::of(error),
            })?;
        if version != 1 {
            return Err(Unread::Damaged(format!(
                "its schema version is {version}, and this build reads 1"
            )));
        }
        let check: Vec<String> = probe
            .prepare("PRAGMA quick_check")
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()
            })
            .map_err(Unread::of)?;
        if check != ["ok"] {
            return Err(Unread::Damaged(format!(
                "its quick check finds: {}",
                check.join("; ")
            )));
        }
    }
    let store = RecordTimes::wrap(
        open(path, Durability::Relaxed, MIGRATIONS)
            .map_err(|error| Unread::Failed(error.to_string()))?,
    );
    let zones = store.read_all()?;
    Ok((store, zones))
}

/// Whether anything stands at `path`, a link included. A name that cannot be read counts as taken.
fn stands(path: &Path) -> bool {
    !matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
