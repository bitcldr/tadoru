//! `serials.sqlite`: the serial witness of the zones (ADR-194,
//! `docs/12-zone-replication/01-serial-witness.md`).
//!
//! A row per apex holds F, the first serial that the apex served, W, the last one, and the digest
//! of the records served with W. The store row holds the lineage of the file and the mark of a lost
//! history. The file belongs to this node and is not replicated. `config` is its one writer.
//!
//! The judgment lives in `zone::Witnessed`. This crate knows nothing about DNS: an apex is the
//! octets of a lowercased name, and a serial is a `u32`. A read holds each row to the bound, so a
//! row past it reads as damaged and never as absent. A row whose apex is no lowercased name fails
//! the read of the whole file, because it can hide the row of a name.
//!
//! One writer. `synchronous=FULL`, because a lost write here is a serial that can go back.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension as _};

use crate::error::StoreError;
use crate::open::{Durability, Migration, open_versioned};

/// The file name inside the state root.
pub const FILE: &str = "serials.sqlite";

/// Every migration, in order. Append only; never edit one that has shipped.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        -- A row per apex, keyed by the apex, so a delete, a new id and a change of `name` all
        -- meet the same row. The bound of W from F is held by the code, on each write and each
        -- read, so a row past it reads as damaged rather than as absent.
        CREATE TABLE witness (
            -- The apex in lowercased wire form.
            apex           BLOB    PRIMARY KEY,
            -- The apex as text, for a person.
            name           TEXT    NOT NULL,
            first          INTEGER NOT NULL CHECK (first BETWEEN 0 AND 4294967295),
            serial         INTEGER NOT NULL CHECK (serial BETWEEN 0 AND 4294967295),
            -- 32 octets, or NULL for a row that `raise` wrote.
            digest         BLOB    CHECK (digest IS NULL OR length(digest) = 32),
            digest_version INTEGER NOT NULL CHECK (digest_version BETWEEN 0 AND 65535),
            state          TEXT    NOT NULL CHECK (state IN ('served', 'fenced')),
            -- The id of the zone that served it last, for a person.
            zone_id        TEXT,
            -- Seconds since 1970, for a person.
            served_at      INTEGER NOT NULL
        ) STRICT;

        -- One row. The lineage tells this file from one made again after a loss (SWF-003), and
        -- `history_lost` stays set for good once a loss is found.
        CREATE TABLE store (
            one          INTEGER PRIMARY KEY CHECK (one = 1),
            made_at      INTEGER NOT NULL,
            lineage      BLOB    NOT NULL CHECK (length(lineage) = 16),
            history_lost INTEGER
        ) STRICT;

        -- The store row comes in the transaction of the tables, so no file holds the tables
        -- without it. `randomblob` takes its octets from the randomness of the operating system.
        INSERT INTO store (one, made_at, lineage, history_lost)
            VALUES (1, unixepoch(), randomblob(16), NULL);
    ",
}];

/// Whether a row says what this node served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessState {
    /// The row says what this node served.
    Served,
    /// The row came from an archive onto a node with no witness of its own, or two histories of
    /// the apex met in a restore. The zone stops until `accept`, `raise` or `reset` names it.
    Fenced,
}

impl WitnessState {
    fn from_label(label: &str) -> Option<Self> {
        match label {
            "served" => Some(Self::Served),
            "fenced" => Some(Self::Fenced),
            _ => None,
        }
    }
}

/// Whether an open made the file or found one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessOpened {
    /// The open made the store: no file was there, or an empty one, or a database with no schema.
    /// The caller tells a first start from a lost witness by its own mark (task 7).
    New,
    /// The open found a store that an earlier open made.
    Existing,
}

/// What the witness holds for one apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRow {
    /// The apex in lowercased wire form: labels, each after its length, and the root octet. The
    /// store writes the text of the column `name` from it, for a person.
    pub apex: Vec<u8>,
    /// F, the first serial of the history of the apex.
    pub first: u32,
    /// W, the last serial that the apex served. It lies less than 2^31 ahead of F.
    pub serial: u32,
    /// The digest of the records served with W, or `None` for a row that `raise` wrote.
    pub digest: Option<[u8; 32]>,
    /// The version of the rules of the digest.
    pub digest_version: u16,
    pub state: WitnessState,
    /// The id of the zone that served W, for a person.
    pub zone_id: Option<String>,
    /// When W served, in seconds since 1970, for a person.
    pub served_at: i64,
}

/// A stored row whose W lies at or past the bound from its F. No write makes one, so it is
/// damaged, and the zone of its apex stops with `witness-bound` until a reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastBoundRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub first: u32,
    pub serial: u32,
}

/// Every row of the witness, in the order of the apex: the good ones, and those past the bound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WitnessRows {
    pub rows: Vec<WitnessRow>,
    pub past_bound: Vec<PastBoundRow>,
}

/// The store row of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessFile {
    /// When the file was made, in seconds since 1970.
    pub made_at: i64,
    /// 16 random octets, made with the file.
    pub lineage: [u8; 16],
    /// When a loss of the witness was found, in seconds since 1970, or `None`.
    pub history_lost: Option<i64>,
}

/// The serial witness: one row per apex, and the store row.
#[derive(Debug)]
pub struct SerialWitness {
    /// A `Mutex` rather than a pool, as for the other stores: one writer, short operations.
    connection: Mutex<Connection>,
    path: PathBuf,
}

impl SerialWitness {
    /// Open it under the state root, creating and migrating as needed, and say whether the open
    /// made the store. Migration 1 makes the store row with the tables, so a file that has its
    /// schema and no store row lost it, and is refused.
    pub fn open(state_root: &Path) -> Result<(Self, WitnessOpened), StoreError> {
        let path = state_root.join(FILE);
        let (connection, before) = open_versioned(&path, Durability::Flush, MIGRATIONS)?;
        if read_file(&connection)?.is_none() {
            return Err(StoreError::unreadable(
                "store",
                "1",
                "no row, though the file holds its schema: the mark of a lost history and the \
                 lineage of the file are gone",
            ));
        }
        let opened = if before == 0 {
            WitnessOpened::New
        } else {
            WitnessOpened::Existing
        };
        let store = Self {
            connection: Mutex::new(connection),
            path,
        };
        Ok((store, opened))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The store row: the lineage and the mark of a lost history.
    pub fn file(&self) -> Result<WitnessFile, StoreError> {
        let connection = self.lock();
        read_file(&connection)?.ok_or_else(|| StoreError::unreadable("store", "1", "no row"))
    }

    /// Every row, in the order of the apex. A row past the bound goes in
    /// [`WitnessRows::past_bound`], so the other rows still read and the zone of that apex alone
    /// stops.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] for a row whose apex is no lowercased name in wire form, or
    /// whose columns do not read. Such a row can stand for the row of a name, so the whole file
    /// does not read.
    pub fn read_all(&self) -> Result<WitnessRows, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!("SELECT {COLUMNS} FROM witness ORDER BY apex"))
            .map_err(|error| StoreError::failed("reading the witness", &error))?;
        let rows = statement
            .query_map([], read_row)
            .map_err(|error| StoreError::failed("reading the witness", &error))?;
        let mut read = WitnessRows::default();
        for row in rows {
            let row = row.map_err(|error| StoreError::failed("reading the witness", &error))??;
            if is_inside_bound(row.serial, row.first) {
                read.rows.push(row);
            } else {
                read.past_bound.push(PastBoundRow {
                    apex: row.apex,
                    first: row.first,
                    serial: row.serial,
                });
            }
        }
        Ok(read)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock means a thread panicked holding it, which leaves the database whole.
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

const COLUMNS: &str =
    "apex, name, first, serial, digest, digest_version, state, zone_id, served_at";

/// Whether `serial` lies less than 2^31 ahead of `first`, as `zone::is_inside_bound` reads it.
fn is_inside_bound(serial: u32, first: u32) -> bool {
    serial.wrapping_sub(first) < 1 << 31
}

/// The store row, or `None` where the file has none.
fn read_file(connection: &Connection) -> Result<Option<WitnessFile>, StoreError> {
    let found: Option<(i64, Vec<u8>, Option<i64>)> = connection
        .query_row(
            "SELECT made_at, lineage, history_lost FROM store WHERE one = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading the store row", &error))?;
    found
        .map(|(made_at, lineage, history_lost)| {
            let lineage = <[u8; 16]>::try_from(lineage.as_slice())
                .map_err(|_| StoreError::unreadable("store", "1", "a lineage of another size"))?;
            Ok(WitnessFile {
                made_at,
                lineage,
                history_lost,
            })
        })
        .transpose()
}

/// One row of [`COLUMNS`], with no check of the bound. The column `name` is for a person, and
/// the read takes nothing from it.
fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<WitnessRow, StoreError>> {
    let apex: Vec<u8> = row.get(0)?;
    let digest: Option<Vec<u8>> = row.get(4)?;
    let state: String = row.get(6)?;
    let (first, serial, version): (i64, i64, i64) = (row.get(2)?, row.get(3)?, row.get(5)?);
    let Some(text) = apex_text(&apex) else {
        return Ok(Err(StoreError::unreadable(
            "witness",
            hex(&apex),
            "an apex that is no lowercased name in wire form",
        )));
    };
    let unreadable = |problem: &str| StoreError::unreadable("witness", text.clone(), problem);
    let built = (|| {
        Ok(WitnessRow {
            first: u32::try_from(first).map_err(|_| unreadable("a first serial out of range"))?,
            serial: u32::try_from(serial).map_err(|_| unreadable("a serial out of range"))?,
            digest: digest
                .map(|digest| <[u8; 32]>::try_from(digest.as_slice()))
                .transpose()
                .map_err(|_| unreadable("a digest of another size"))?,
            digest_version: u16::try_from(version)
                .map_err(|_| unreadable("a digest version out of range"))?,
            state: WitnessState::from_label(&state)
                .ok_or_else(|| unreadable("an unknown state"))?,
            zone_id: row.get(7).map_err(|error| unreadable(&error.to_string()))?,
            served_at: row.get(8).map_err(|error| unreadable(&error.to_string()))?,
            apex: apex.clone(),
        })
    })();
    Ok(built)
}

/// The octets in hexadecimal, for an apex that has no text.
fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// The apex as text with its root dot, or `None` where `apex` is no name in lowercased wire
/// form: labels of 1 to 63 octets, each after its length, the root octet last, 255 octets at most,
/// and no capital letter.
fn apex_text(apex: &[u8]) -> Option<String> {
    if apex.len() > 255 || apex.iter().any(u8::is_ascii_uppercase) {
        return None;
    }
    let mut text = String::new();
    let mut rest = apex;
    loop {
        let (&length, tail) = rest.split_first()?;
        if length == 0 {
            return tail.is_empty().then(|| {
                if text.is_empty() {
                    String::from(".")
                } else {
                    text
                }
            });
        }
        let label = tail.get(..usize::from(length)).filter(|_| length <= 63)?;
        for &octet in label {
            match octet {
                b'.' | b'\\' => text.push_str(&format!("\\{}", octet as char)),
                0x21..=0x7e => text.push(octet as char),
                _ => text.push_str(&format!("\\{octet:03}")),
            }
        }
        text.push('.');
        rest = tail.get(usize::from(length)..)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
