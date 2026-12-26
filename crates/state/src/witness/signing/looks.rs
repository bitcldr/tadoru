//! What the looks at the parents of the signed zones keep: the running waits, the largest TTL of a
//! DS set, the name servers that a parent named, and that a first DS wait ended.
//!
//! A write of a wait names the revision of the row that its caller read, so a result of an older
//! look never takes the place of a newer one. Each write checks the [`SigningBasis`] too.

use std::net::{IpAddr, SocketAddr};

use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::decide;
use super::{MAX_SERVER_ROWS, MAX_SERVERS_OF_APEX, RestoreId, SigningBasis, SigningWait, WaitKind};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, apex_text};

/// The ninth migration of the part `serials`: the goal and the revision of a wait, that a first DS
/// wait ended, and what the parent of an apex showed.
pub(in crate::witness) const MIGRATION_9: &str = "
    -- The number of what the wait is for, and the number of the writes of the row.
    ALTER TABLE signing_waits ADD COLUMN goal INTEGER NOT NULL DEFAULT 0 CHECK (goal >= 0);
    ALTER TABLE signing_waits
        ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1);

    -- The SHA-256 digest of the DNSKEY data of the key with which the first DS wait ended, and
    -- when, or both NULL while none ended.
    ALTER TABLE served_signed ADD COLUMN ds_ready BLOB
        CHECK (ds_ready IS NULL OR length(ds_ready) = 32);
    ALTER TABLE served_signed ADD COLUMN ds_ready_at INTEGER
        CHECK ((ds_ready_at IS NULL) = (ds_ready IS NULL));

    -- What the parent of an apex showed: the largest TTL of a DS set, and the wait that runs since
    -- a server of it did not fit the list.
    CREATE TABLE signing_parent (
        apex            BLOB    PRIMARY KEY,
        name            TEXT    NOT NULL,
        largest_ds_ttl  INTEGER CHECK (largest_ds_ttl IS NULL
                                       OR largest_ds_ttl BETWEEN 0 AND 4294967295),
        lost_restore_id BLOB    CHECK (lost_restore_id IS NULL OR length(lost_restore_id) = 16),
        lost_proved_ms  INTEGER CHECK (lost_proved_ms IS NULL OR lost_proved_ms >= 0),
        lost_boot_id    BLOB    CHECK (lost_boot_id IS NULL OR length(lost_boot_id) = 16),
        lost_boot_ms    INTEGER CHECK (lost_boot_ms IS NULL OR lost_boot_ms >= 0),
        CHECK ((lost_proved_ms IS NULL) = (lost_boot_id IS NULL)),
        CHECK ((lost_proved_ms IS NULL) = (lost_boot_ms IS NULL)),
        CHECK (lost_proved_ms IS NOT NULL OR lost_restore_id IS NULL)
    ) STRICT;

    -- Each address that a parent named for an apex, with the wait since it was last seen there.
    CREATE TABLE signing_servers (
        apex       BLOB    NOT NULL,
        address    BLOB    NOT NULL CHECK (length(address) IN (4, 16)),
        port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        restore_id BLOB    CHECK (restore_id IS NULL OR length(restore_id) = 16),
        proved_ms  INTEGER NOT NULL CHECK (proved_ms >= 0),
        boot_id    BLOB    NOT NULL CHECK (length(boot_id) = 16),
        boot_ms    INTEGER NOT NULL CHECK (boot_ms >= 0),
        PRIMARY KEY (apex, address, port)
    ) STRICT;
";

/// A wait that a row holds, with the numbers of the clock of its last look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningWait {
    /// The last restore when the wait began.
    pub restore: Option<RestoreId>,
    /// The proved time, and the monotonic time of the last look in its boot, in milliseconds.
    pub proved_ms: u64,
    pub boot_id: [u8; 16],
    pub boot_ms: u64,
}

/// What the parent of an apex showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningParent {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// The largest TTL of a DS set of the apex, in seconds, or `None` where none was seen.
    pub largest_ds_ttl: Option<u32>,
    /// The wait since a server did not fit the list of the apex. While it runs, the list is not
    /// whole.
    pub lost: Option<RunningWait>,
}

/// One address that a parent named for an apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningServer {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub server: SocketAddr,
    pub wait: RunningWait,
}

/// What one look at the parent of an apex saw.
#[derive(Debug, Clone, Copy)]
pub struct ParentLook<'a> {
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    /// The largest TTL of a DS set in this look.
    pub ds_ttl: Option<u32>,
    /// Each address that the parent names for the apex.
    pub named: &'a [SocketAddr],
    /// The wait that each sighting starts, with no time proved.
    pub begun: RunningWait,
}

pub(super) fn octets_of(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

impl SerialWitness {
    /// Write `wait` where its row has the revision `expect`, or where there is no row and `expect`
    /// is `None`, and give the revision of the row after the write. The revision of `wait` is not
    /// read.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where the basis or the row is another one, and
    /// [`StoreError::SigningFull`] past [`super::MAX_WAITS`]. Each writes nothing.
    pub fn put_wait(
        &self,
        basis: &SigningBasis,
        wait: &SigningWait,
        expect: Option<u64>,
    ) -> Result<u64, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            standing(transaction, &wait.apex, wait.kind, expect)?;
            let revision = expect.map_or(1, |revision| revision.saturating_add(1));
            transaction
                .prepare_cached(
                    "INSERT OR REPLACE INTO signing_waits (apex, name, kind, restore_id,
                         key_identity, serial, needed_ms, proved_ms, boot_id, boot_ms, goal,
                         revision)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )
                .and_then(|mut statement| {
                    statement.execute(params![
                        wait.apex,
                        apex_text(&wait.apex).unwrap_or_default(),
                        wait.kind.word(),
                        wait.restore.map(RestoreId::octets),
                        wait.key_identity,
                        wait.serial,
                        column(wait.needed_ms),
                        column(wait.proved_ms),
                        wait.boot_id,
                        column(wait.boot_ms),
                        column(wait.goal),
                        column(revision),
                    ])
                })
                .map_err(|error| StoreError::failed("writing a wait", &error))?;
            counted(transaction, "signing_waits", "waits", super::MAX_WAITS)?;
            Ok(revision)
        })
    }

    /// Take away the wait of `apex` and `kind` with the revision `expect`. With `ready`, the same
    /// transaction writes that the first DS wait of the apex ended at `now` with that key, which is
    /// the SHA-256 digest of its DNSKEY data.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where the basis or the row is another one, or where `ready` is
    /// given for an apex that is not served signed. Each writes nothing.
    pub fn end_wait(
        &self,
        basis: &SigningBasis,
        (apex, kind): (&[u8], WaitKind),
        expect: u64,
        ready: Option<[u8; 32]>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            standing(transaction, apex, kind, Some(expect))?;
            transaction
                .execute(
                    "DELETE FROM signing_waits WHERE apex = ?1 AND kind = ?2",
                    params![apex, kind.word()],
                )
                .map_err(|error| StoreError::failed("ending a wait", &error))?;
            if let Some(key) = ready {
                let written = transaction
                    .execute(
                        "UPDATE served_signed SET ds_ready = ?2, ds_ready_at = ?3 WHERE apex = ?1",
                        params![apex, key, now.value()],
                    )
                    .map_err(|error| StoreError::failed("ending a wait", &error))?;
                if written == 0 {
                    return Err(StoreError::SigningStale {
                        what: "zone that is served signed",
                    });
                }
            }
            Ok(())
        })
    }

    /// Keep what `look` saw: the larger TTL, and each address with a wait that begins again. An
    /// address past [`MAX_SERVERS_OF_APEX`], or past [`MAX_SERVER_ROWS`] for all, is not written,
    /// and the same transaction marks the list of the apex as not whole, with the wait of `look`.
    /// Nothing ever takes a row away here.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, and
    /// [`StoreError::SigningFull`] past the rows of the parents. Each writes nothing.
    pub fn saw_parent(
        &self,
        basis: &SigningBasis,
        look: &ParentLook<'_>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            let failed = |error: rusqlite::Error| StoreError::failed("keeping a look", &error);
            parent_row(transaction, look.apex)?;
            transaction
                .execute(
                    "UPDATE signing_parent SET largest_ds_ttl =
                         MAX(COALESCE(largest_ds_ttl, ?2), COALESCE(?2, largest_ds_ttl))
                     WHERE apex = ?1",
                    params![look.apex, look.ds_ttl],
                )
                .map_err(failed)?;
            let mut lost = false;
            for server in look.named {
                lost |= !sighted(transaction, look.apex, *server, look.begun)?;
            }
            if lost {
                set_lost(transaction, look.apex, Some(look.begun))?;
            }
            counted(
                transaction,
                "signing_parent",
                "parents",
                super::MAX_SIGNED_ROWS,
            )?;
            Ok(())
        })
    }

    /// Keep the wait of one address of `apex` after a look, or take the row away with `None` where
    /// its wait ended. A row that is gone stays gone.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands.
    pub fn keep_server(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        server: SocketAddr,
        wait: Option<RunningWait>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            let key = params![apex, octets_of(server.ip()), server.port()];
            let written = match wait {
                Some(wait) => transaction.execute(
                    "UPDATE signing_servers SET restore_id = ?4, proved_ms = ?5, boot_id = ?6,
                         boot_ms = ?7 WHERE apex = ?1 AND address = ?2 AND port = ?3",
                    params![
                        apex,
                        octets_of(server.ip()),
                        server.port(),
                        wait.restore.map(RestoreId::octets),
                        column(wait.proved_ms),
                        wait.boot_id,
                        column(wait.boot_ms),
                    ],
                ),
                None => transaction.execute(
                    "DELETE FROM signing_servers WHERE apex = ?1 AND address = ?2 AND port = ?3",
                    key,
                ),
            };
            written
                .map(drop)
                .map_err(|error| StoreError::failed("keeping the wait of a server", &error))
        })
    }

    /// Keep the wait of the mark that says the list of `apex` is not whole, or take the mark away
    /// with `None` where its wait ended.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands.
    pub fn keep_lost(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        wait: Option<RunningWait>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            set_lost(transaction, apex, wait)
        })
    }
}

/// A number of a wait for its column: a number that does not fit is the largest one.
fn column(number: u64) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

/// Refuse where the row of the wait of `apex` and `kind` does not have the revision `expect`.
fn standing(
    transaction: &Transaction<'_>,
    apex: &[u8],
    kind: WaitKind,
    expect: Option<u64>,
) -> Result<(), StoreError> {
    let found: Option<i64> = transaction
        .query_row(
            "SELECT revision FROM signing_waits WHERE apex = ?1 AND kind = ?2",
            params![apex, kind.word()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a wait", &error))?;
    match found == expect.map(column) {
        true => Ok(()),
        false => Err(StoreError::SigningStale { what: "wait" }),
    }
}

fn counted(
    transaction: &Transaction<'_>,
    table: &'static str,
    what: &'static str,
    limit: usize,
) -> Result<(), StoreError> {
    let count: i64 = transaction
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .map_err(|error| StoreError::failed("counting the tables of the signing", &error))?;
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    match count > limit {
        true => Err(StoreError::SigningFull { what, count, limit }),
        false => Ok(()),
    }
}

/// Make the row of the parent of `apex`, where there is none.
pub(super) fn parent_row(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO signing_parent (apex, name) VALUES (?1, ?2) ON CONFLICT (apex) DO NOTHING",
            params![apex, apex_text(apex).unwrap_or_default()],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("keeping a look", &error))
}

/// Set or take away the mark of `apex`.
pub(super) fn set_lost(
    transaction: &Transaction<'_>,
    apex: &[u8],
    wait: Option<RunningWait>,
) -> Result<(), StoreError> {
    parent_row(transaction, apex)?;
    transaction
        .execute(
            "UPDATE signing_parent SET lost_restore_id = ?2, lost_proved_ms = ?3,
                 lost_boot_id = ?4, lost_boot_ms = ?5 WHERE apex = ?1",
            params![
                apex,
                wait.and_then(|wait| wait.restore.map(RestoreId::octets)),
                wait.map(|wait| column(wait.proved_ms)),
                wait.map(|wait| wait.boot_id),
                wait.map(|wait| column(wait.boot_ms)),
            ],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("marking a list of servers", &error))
}

/// Write that `server` was seen for `apex`, with its wait, or say that there is no room for it.
pub(super) fn sighted(
    transaction: &Transaction<'_>,
    apex: &[u8],
    server: SocketAddr,
    wait: RunningWait,
) -> Result<bool, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("keeping a look", &error);
    let room: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_servers WHERE apex = ?1 AND address = ?2
                 AND port = ?3)
             OR ((SELECT COUNT(*) FROM signing_servers WHERE apex = ?1) < ?4
                 AND (SELECT COUNT(*) FROM signing_servers) < ?5)",
            params![
                apex,
                octets_of(server.ip()),
                server.port(),
                MAX_SERVERS_OF_APEX,
                MAX_SERVER_ROWS
            ],
            |row| row.get(0),
        )
        .map_err(failed)?;
    if !room {
        return Ok(false);
    }
    transaction
        .execute(
            "INSERT OR REPLACE INTO signing_servers
                 (apex, address, port, restore_id, proved_ms, boot_id, boot_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                apex,
                octets_of(server.ip()),
                server.port(),
                wait.restore.map(RestoreId::octets),
                column(wait.proved_ms),
                wait.boot_id,
                column(wait.boot_ms),
            ],
        )
        .map_err(failed)?;
    Ok(true)
}
