//! The time that each record of a zone last changed on this node: the part `record_times` of the
//! state file.
//!
//! The part is derived state. If it goes, only the times go, so it never stops a start: its rule of
//! a loss is to come back empty. The open of the state file at a start checks the structure of the
//! part, migrates it, and reads every point and row with each value checked, before it gives a row
//! (`crate::state_file`). A part that fails a check, or holds the schema of a later build, is made
//! again empty by the salvage of that step. Only `OpenedState` opens the part at a start.
//!
//! Every write of the part goes through the write queue of the process: the ask, the mutex of the
//! part by the deadline of the ask, then one `BEGIN IMMEDIATE` inside the queue. The whole write of
//! the times of a zone is a long write, which takes the long slot first.
//!
//! The checks find every value that breaks a rule. A flipped bit inside a value that still keeps
//! every rule, such as a time, reads as that value: SQLite keeps no checksum of a page, as in every
//! SQLite store of this server.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, Transaction, params};
use sqlite_base::part::{Busy, Part};
use sqlite_base::write::WriteQueue;
use tadoru_core::{Revision, UnixSeconds};

use crate::error::StoreError;
use crate::open::Migration;
use crate::part_lock::PartLock;

/// The last second that a time holds, 9999-12-31T23:59:59Z: the range of `zone::Refreshed`.
pub const MAX_TIME: UnixSeconds = UnixSeconds::new(253_402_300_799);
/// The largest lifetime of a record (RFC 2181 section 8).
pub const MAX_TTL: u32 = 2_147_483_647;
/// The longest zone id, `zone::ZoneId::MAX`. This crate does not depend on `zone`.
const MAX_ZONE_ID: usize = 40;

/// The steps of the part. The state file has one application id, so no step sets one.
///
/// The file keeps the text of each `CREATE`, with its spaces, and the copy of a part holds a file
/// to that text. So the text of a step never changes, not even its indent.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "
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
    },
    // Empties the part once. A build before this step could take times as proved that a cut, a
    // remake or a rollback with the server stopped had made wrong, and store them at a later point.
    // Nothing tells such a row from a true one. Both tables are named, because a step runs with the
    // foreign keys off.
    Migration {
        version: 2,
        statements: "
            DELETE FROM times;
            DELETE FROM points;
        ",
    },
];

/// Whether a record is served or turned off, which the off flag of a row holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    /// The record is served.
    On,
    /// The record is turned off: the zone keeps it and serves it no more.
    Off,
}

impl Switch {
    /// `Off` where `off` is true, as the off flag of a row and of a change of times says.
    pub const fn from_off(off: bool) -> Self {
        if off { Self::Off } else { Self::On }
    }
}

/// The lifetime, the off flag and the time of one record. Built only by [`Timed::new`], so a row
/// never holds a value that the read of a start refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    ttl: u32,
    off: bool,
    at: UnixSeconds,
}

impl Timed {
    /// `None` for a lifetime past [`MAX_TTL`], and for a time of 0 or past [`MAX_TIME`].
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// use state::record_times::{Switch, Timed};
    /// let _ = Timed::new(300, Switch::On, 1_000_i64);
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// use state::record_times::{Switch, Timed};
    /// let timed = Timed::new(300, Switch::On, tadoru_core::UnixSeconds::new(1_000));
    /// assert!(timed.is_some());
    /// ```
    pub fn new(ttl: u32, switch: Switch, at: UnixSeconds) -> Option<Self> {
        (ttl <= MAX_TTL && (1..=MAX_TIME.value()).contains(&at.value())).then_some(Self {
            ttl,
            off: switch == Switch::Off,
            at,
        })
    }

    pub fn switch(self) -> Switch {
        Switch::from_off(self.off)
    }

    pub fn ttl(self) -> u32 {
        self.ttl
    }

    pub fn off(self) -> bool {
        self.off
    }

    pub fn at(self) -> UnixSeconds {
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
    /// The records version: the version of the inputs of a zone.
    pub version: [u8; 16],
    pub revision: Revision,
    /// The identity of the record of the revision.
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

/// What the open of the state file at a start found of the part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimesFound {
    /// A part that passed every check.
    Read,
    /// No state file and no side file of one. The start made the file, with the part empty.
    Made,
    /// A `-wal`, a `-shm` or a `-journal` with no state file, moved aside before the start made the
    /// file, with the part empty.
    Orphans { moved: Vec<PathBuf> },
    /// A part that failed a check. The salvage made it again empty in a new file, and moved the
    /// damaged file and its side files aside to the names of `moved`.
    Damaged {
        moved: Vec<PathBuf>,
        problem: String,
    },
}

/// The part that a start opened, what the open of the state file found, and the times of each
/// zone that its checks read.
#[derive(Debug)]
pub struct TimesStart {
    pub store: RecordTimes,
    pub found: TimesFound,
    pub zones: BTreeMap<String, ZoneTimes>,
}

/// The part `record_times`. Only the command applier writes it, and a restore empties it.
#[derive(Debug)]
pub struct RecordTimes {
    connection: PartLock,
}

impl RecordTimes {
    /// Open the part in the state file of `state_root`, which stands. For `OpenedState` and the
    /// empty of a restore alone: a start opens the part only after its check.
    pub(crate) fn open(state_root: &Path) -> Result<Self, StoreError> {
        crate::state_file::hooks::count_a_writer_open();
        let connection =
            sqlite_base::part::open_part(state_root, Part::RecordTimes, MIGRATIONS, Busy::Handled)?;
        Ok(Self {
            connection: PartLock::new(Part::RecordTimes, connection),
        })
    }

    /// Run `body` as one short write of the part, in the write queue of the process.
    fn short<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let ask = WriteQueue::of_the_process().ask();
        let mut connection = self.connection.take_by(ask.deadline())?;
        ask.write(&mut connection, body)
    }

    /// Run `body` as one long write of the part: the long slot first, before the mutex of the part.
    fn long<T>(
        &self,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let ask = WriteQueue::of_the_process().ask_long();
        let mut connection = self.connection.take_by(ask.deadline())?;
        ask.write(&mut connection, body)
    }

    /// Write the rows of one change of `zone` and its new point, in one transaction. A whole write
    /// of a zone is a long write, which waits for the duty cycle of the long writes of the process.
    pub fn write(
        &self,
        zone: &str,
        write: TimesWrite<'_>,
        point: &TimesPoint,
    ) -> Result<(), StoreError> {
        let point = stored_point(zone, point)?;
        let body = |transaction: &Transaction<'_>| {
            write_rows(transaction, zone, write, &point)?;
            hooks::before_the_commit();
            Ok(())
        };
        match write {
            TimesWrite::Delta { .. } => self.short(body),
            TimesWrite::Whole { .. } => self.long(body),
        }
    }

    /// Move the point of each zone of `zones` to `revision` and its record, in one write: the zones
    /// that a generation leaves. A zone with no point is passed over.
    ///
    /// The revision is a [`Revision`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(times: &state::record_times::RecordTimes) {
    ///     let _ = times.move_points(&["example.test"], 7_u64, [0; 32]);
    /// }
    /// ```
    ///
    /// The same call with a revision builds:
    ///
    /// ```
    /// fn takes(times: &state::record_times::RecordTimes) {
    ///     let revision = tadoru_core::Revision::new(7);
    ///     let _ = times.move_points(&["example.test"], revision, [0; 32]);
    /// }
    /// ```
    pub fn move_points(
        &self,
        zones: &[&str],
        revision: Revision,
        record: [u8; 32],
    ) -> Result<(), StoreError> {
        let revision = stored_number("revision", revision.value())?;
        let failed =
            |error: rusqlite::Error| StoreError::failed("moving the points of the times", &error);
        self.short(|transaction| {
            let mut statement = transaction
                .prepare("UPDATE points SET revision = ?1, record = ?2 WHERE zone = ?3")
                .map_err(failed)?;
            for zone in zones {
                statement
                    .execute(params![revision, record.as_slice(), zone])
                    .map_err(failed)?;
            }
            Ok(())
        })
    }

    /// Delete the rows and the point of `zone`.
    pub fn delete_zone(&self, zone: &str) -> Result<(), StoreError> {
        self.short(|transaction| {
            // The rows go with the point, by the cascade of their key.
            transaction
                .execute("DELETE FROM points WHERE zone = ?1", params![zone])
                .map(drop)
                .map_err(|error| StoreError::failed("deleting the times of a zone", &error))
        })
    }
}

/// The statements of one write of the times of `zone`, inside its transaction.
fn write_rows(
    transaction: &Transaction<'_>,
    zone: &str,
    write: TimesWrite<'_>,
    point: &StoredPoint,
) -> Result<(), StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("writing the times", &error);
    hooks::rows_began(transaction);
    transaction
        .execute(
            // An upsert and not a replace: a replace deletes the point first, and the cascade of
            // the key then deletes every row of the zone.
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
                params![
                    zone,
                    digest.as_slice(),
                    timed.ttl,
                    timed.off,
                    timed.at.value()
                ],
            )
            .map_err(failed)?;
    }
    Ok(())
}

/// Every point and every row that `connection` reads in the part, each value checked, or why the
/// part does not read. The caller holds one read transaction around it, and bounds the length of a
/// value, so a damaged cell that claims a longer one fails at once.
pub(crate) fn read_rows(connection: &Connection) -> Result<BTreeMap<String, ZoneTimes>, Unread> {
    let mut zones = BTreeMap::new();
    let mut points = connection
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
    let mut times = connection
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
        stored_number("revision", point.revision.value())?,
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
        revision: Revision::new(number(row, 2, "revision")?),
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
    let timed = Timed::new(
        ttl,
        Switch::from_off(off),
        UnixSeconds::new(i64::try_from(at).unwrap_or(i64::MAX)),
    )
    .ok_or_else(|| format!("of zone {zone} holds the lifetime {ttl} and the time {at}"))?;
    Ok((zone, digest, timed))
}

/// Why the part gives no row: a file that fails a check, or a cause outside it.
#[derive(Debug)]
pub(crate) enum Unread {
    /// The part breaks a rule: a page is damaged, a value is past the longest that a read takes,
    /// or a value is not what this build writes.
    Damaged(String),
    /// A failure that says nothing of the part, such as its permissions, the disk or the memory.
    Failed(String),
}

impl Unread {
    /// An error of SQLite: damage where SQLite reads the file as no database or as corrupt, where
    /// a value is past the longest that the read takes, or where a value has another type than its
    /// column, and a failure otherwise.
    fn of(error: rusqlite::Error) -> Self {
        let damaged = match &error {
            rusqlite::Error::SqliteFailure(failure, _) => {
                matches!(
                    failure.code,
                    rusqlite::ErrorCode::NotADatabase
                        | rusqlite::ErrorCode::DatabaseCorrupt
                        | rusqlite::ErrorCode::TooBig
                ) || crate::short_read::is_cut(&error)
            }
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

impl std::fmt::Display for Unread {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Damaged(problem) | Self::Failed(problem) => formatter.write_str(problem),
        }
    }
}

/// A build without the hooks of the tests has their fallbacks: no hook runs in a write of the
/// times.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use rusqlite::Transaction;

    #[inline(always)]
    pub(super) fn before_the_commit() {}

    #[inline(always)]
    pub(super) fn rows_began(_: &Transaction<'_>) {}
}

/// The hooks of a write of the times: the point before its commit, which a test of another crate
/// sets through `state_file::testing`, and the note of its begin, for the tests of this crate.
/// Only a test build and a debug build with the feature `test-support` hold them.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks {
    use rusqlite::Transaction;

    /// A write of the times on this thread wrote its rows and has not committed: the hook of a test
    /// of [`crate::state_file::testing::WritePoint::TimesBeforeCommit`] runs.
    pub(super) fn before_the_commit() {
        crate::state_file::testing::hooks::reached(
            crate::state_file::testing::WritePoint::TimesBeforeCommit,
        );
    }

    /// A write of the times on this thread began its transaction.
    #[cfg(test)]
    pub(super) fn rows_began(transaction: &Transaction<'_>) {
        super::tests::began(transaction);
    }

    /// Outside the tests of this crate, nothing notes the begin of a write.
    #[cfg(not(test))]
    #[inline(always)]
    pub(super) fn rows_began(_: &Transaction<'_>) {}

    #[cfg(test)]
    impl super::RecordTimes {
        /// Every point and every row, each value checked, read through the part's own connection.
        pub(crate) fn read_all(
            &self,
        ) -> Result<std::collections::BTreeMap<String, super::ZoneTimes>, crate::error::StoreError>
        {
            let mut connection = self.connection.take();
            let read = connection
                .transaction()
                .map_err(|error| crate::error::StoreError::failed("reading the times", &error))?;
            super::read_rows(&read).map_err(|unread| crate::error::StoreError::Failed {
                operation: "reading the times",
                problem: unread.to_string(),
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
