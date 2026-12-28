//! What the looks at the parents of the signed zones keep: the running waits, the largest TTL of a
//! DS set, the name servers that a parent named, and that a first DS wait ended.
//!
//! A write of a wait names the revision of the row that its caller read, so a result of an older
//! look never takes the place of a newer one. Each write checks the [`SigningBasis`] too.

use std::net::{IpAddr, SocketAddr};

use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::decide;
use super::in_use::zsk_in;
use super::{
    MAX_SERVER_ROWS, MAX_SERVERS_OF_APEX, RestoreId, SigningBasis, SigningFact, SigningWait,
    WaitKind, rests_on,
};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, apex_text};

/// The ninth migration of the part `serials`: the goal and the revision of a wait, that a first DS
/// wait ended, and what the parent of an apex showed.
pub(in crate::witness) const MIGRATION_9: &str = "
    -- The number of what the wait is for, 0 where it has none, and the number of the last write
    -- of the row.
    ALTER TABLE signing_waits ADD COLUMN goal INTEGER NOT NULL DEFAULT 0 CHECK (goal >= 0);
    ALTER TABLE signing_waits
        ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1);

    -- The last number that a write of a wait took, so no row that replaces one that is gone has
    -- its number.
    ALTER TABLE store ADD COLUMN wait_revision INTEGER NOT NULL DEFAULT 1
        CHECK (wait_revision >= 1);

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

/// The TTL of the DS sets of an apex that were seen. A known TTL and an unknown one can stand beside
/// each other, and neither takes the other away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DsTtlSeen {
    /// The largest known TTL, in seconds, or `None` where none is known.
    pub largest: Option<u32>,
    /// Whether a DS set was seen whose TTL is not known.
    pub is_unknown: bool,
}

impl DsTtlSeen {
    /// Whether a DS set was seen, with a known TTL or with none.
    pub const fn is_seen(self) -> bool {
        self.largest.is_some() || self.is_unknown
    }

    /// Both of them: the larger TTL, and the word that one is not known where either has it.
    #[must_use]
    pub fn with(self, other: Self) -> Self {
        Self {
            largest: self.largest.max(other.largest),
            is_unknown: self.is_unknown || other.is_unknown,
        }
    }
}

/// What the parent of an apex showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningParent {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// The TTL of each DS set of the apex that a look saw.
    pub ds_ttl: DsTtlSeen,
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

/// What a write of a look asks of the row of its apex, in the transaction of the write.
#[derive(Debug, Clone, Copy)]
pub struct ApexSeen<'a> {
    /// Since when the apex was served signed at the read.
    pub since: UnixSeconds,
    /// Whether a hold of the apex refuses the write.
    pub unheld: bool,
    /// The number of the goal, or 0 for none, and each stated fact of the apex at the read. `None` for a
    /// write that is right whatever a person said since.
    pub said: Option<(u64, &'a [SigningFact])>,
}

/// One write of what a look saw. Each one is the method of the witness with the same name.
#[derive(Debug, Clone, Copy)]
pub enum LookWrite<'a> {
    SawParent {
        ds_ttl: DsTtlSeen,
        named: &'a [SocketAddr],
        begun: RunningWait,
        cut: bool,
    },
    KeepServer {
        server: SocketAddr,
        read: RunningWait,
        wait: Option<RunningWait>,
    },
    KeepLost {
        read: RunningWait,
        wait: Option<RunningWait>,
    },
    PutWait {
        wait: &'a SigningWait,
        expect: Option<&'a SigningWait>,
        ds_ttl: DsTtlSeen,
    },
    EndWait {
        expect: &'a SigningWait,
        ready: Option<[u8; 32]>,
        at: UnixSeconds,
    },
    WithdrawReady {
        key: [u8; 32],
        wait: &'a SigningWait,
        expect: Option<&'a SigningWait>,
    },
    DropReady {
        key: [u8; 32],
    },
    /// [`SerialWitness::note_zsk`].
    KeepZsk {
        key_file: [u8; 32],
        zsk: [u8; 32],
        now: UnixSeconds,
    },
}

impl LookWrite<'_> {
    /// Whether the write adds time to a wait, begins one or ends one, or takes a row of the history
    /// away. A wait that keeps no boot of a last look counts nothing at the next one, so such a
    /// write takes time away or keeps it as it is.
    pub fn adds_time(&self) -> bool {
        match *self {
            Self::EndWait { .. } | Self::KeepZsk { .. } => true,
            Self::PutWait { wait, .. } => wait.boot_id != [0; 16],
            Self::KeepServer { wait, .. } | Self::KeepLost { wait, .. } => {
                wait.is_none_or(|wait| wait.boot_id != [0; 16])
            }
            Self::SawParent { .. } | Self::WithdrawReady { .. } | Self::DropReady { .. } => false,
        }
    }
}

/// What one look at the parent of an apex saw.
#[derive(Debug, Clone, Copy)]
pub struct ParentLook<'a> {
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    /// The TTL of the DS sets in this look.
    pub ds_ttl: DsTtlSeen,
    /// Each address that the parent names for the apex.
    pub named: &'a [SocketAddr],
    /// The wait that each sighting starts, with no time proved.
    pub begun: RunningWait,
    /// A bound cut an address that the parent named, so `named` lacks it.
    pub cut: bool,
}

pub(super) fn octets_of(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

impl SerialWitness {
    /// Write `wait` where its row is still `expect`, the row that the caller read, or where there
    /// is no row and `expect` is `None`, and give the revision of the row after the write. The
    /// revision of `wait` is not read. The same transaction keeps `ds_ttl`, the larger TTL and that one
    /// is not known, so a reset that a DS set causes is never kept without them.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where the basis or the row is another one, where the apex is
    /// not served signed, or where `expect` is `None` and the zone is served with another key file
    /// than `wait` names, and [`StoreError::SigningFull`] past [`super::MAX_WAITS`] or the rows of
    /// the parents. Each writes nothing.
    pub fn put_wait(
        &self,
        basis: &SigningBasis,
        wait: &SigningWait,
        expect: Option<&SigningWait>,
        ds_ttl: DsTtlSeen,
    ) -> Result<u64, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, &wait.apex)?;
            put_in(transaction, wait, expect, ds_ttl)
        })
    }

    /// Take back that the first DS wait of the apex of `wait` ended with `key`, and write `wait`,
    /// the first DS wait that begins again, in one transaction. `expect` is as in
    /// [`Self::put_wait`]. It gives the revision of the new row, or `None` where no first DS wait
    /// of the apex ended with `key`, and then it writes nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where the basis or the row is another one, where the apex is
    /// not served signed, where the zone is served with another key file than `wait` names, or
    /// where `wait` has another kind than [`WaitKind::Dnskey`], and
    /// [`StoreError::SigningFull`] past [`super::MAX_WAITS`]. Each writes nothing.
    pub fn withdraw_ready(
        &self,
        basis: &SigningBasis,
        key: [u8; 32],
        wait: &SigningWait,
        expect: Option<&SigningWait>,
    ) -> Result<Option<u64>, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, &wait.apex)?;
            withdraw_in(transaction, key, wait, expect)
        })
    }

    /// Take back that the first DS wait of `apex` ended with `key`, and write no wait: another
    /// wait, of a change of the zone signing key, holds the row that the first DS wait needs, and
    /// that row stays. It gives `false` where no first DS wait of the apex ended with `key`.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands or the apex is not served
    /// signed. It writes nothing.
    pub fn drop_ready(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        key: [u8; 32],
    ) -> Result<bool, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, apex)?;
            unready(transaction, apex, key)
        })
    }

    /// Take away the wait that is still `expect`, the row that the caller read. With `ready`, the
    /// same transaction writes that the first DS wait of the apex ended at `now` with that key,
    /// which is the SHA-256 digest of its DNSKEY data. The first DS wait has the kind
    /// [`WaitKind::Dnskey`].
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where the basis or the row is another one, where the apex is
    /// not served signed, or where `ready` is given for a wait of another kind. Each writes
    /// nothing.
    pub fn end_wait(
        &self,
        basis: &SigningBasis,
        expect: &SigningWait,
        ready: Option<[u8; 32]>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, &expect.apex)?;
            end_in(transaction, expect, ready, now)
        })
    }

    /// Keep what `look` saw: the TTL of the DS sets, and each address with a wait that begins again. Where
    /// the look says that a bound cut an address, the list of the apex is marked as not whole. An
    /// address past [`MAX_SERVERS_OF_APEX`], or past [`MAX_SERVER_ROWS`] for all, is not written,
    /// and the same transaction marks the list of the apex as not whole, with the wait of `look`.
    /// Nothing ever takes a row away here.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands or the apex is not served
    /// signed, and [`StoreError::SigningFull`] past the rows of the parents. Each writes nothing.
    pub fn saw_parent(
        &self,
        basis: &SigningBasis,
        look: &ParentLook<'_>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, look.apex)?;
            saw_in(transaction, look)
        })
    }

    /// Keep the wait of one address of `apex` after a look, or take the row away with `None` where
    /// its wait ended. `read` is the wait that the caller read.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, the apex is not served
    /// signed, or the row is gone or has another wait. Each writes nothing.
    pub fn keep_server(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        server: SocketAddr,
        read: RunningWait,
        wait: Option<RunningWait>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, apex)?;
            keep_server_in(transaction, apex, server, read, wait)
        })
    }

    /// Keep the wait of the mark that says the list of `apex` is not whole, or take the mark away
    /// with `None` where its wait ended. `read` is the wait that the caller read. It writes no row
    /// of a parent.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, the apex is not served
    /// signed, or the mark is gone or has another wait. Each writes nothing.
    pub fn keep_lost(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        read: RunningWait,
        wait: Option<RunningWait>,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            served(transaction, apex)?;
            keep_lost_in(transaction, apex, read, wait)
        })
    }

    /// Write `write`, which a look at `apex` saw, in one transaction with what it asks of `seen`.
    /// It gives the revision of a wait where the write made one. The apex of each wait in `write`
    /// is `apex`: the caller compares them.
    ///
    /// # Errors
    ///
    /// As the method of the same name of the write. Also [`StoreError::SigningStale`] where the
    /// apex is served signed since another time than the read gave, is held and `seen` asks that it is
    /// not, or where somebody chose a goal or stated a fact for its rollover since the read and `seen`
    /// asks for that. Each writes nothing.
    pub fn look_write(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        seen: ApexSeen<'_>,
        write: &LookWrite<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            seen_stands(transaction, apex, seen)?;
            match *write {
                LookWrite::SawParent {
                    ds_ttl,
                    named,
                    begun,
                    cut,
                } => {
                    let look = ParentLook {
                        apex,
                        ds_ttl,
                        named,
                        begun,
                        cut,
                    };
                    saw_in(transaction, &look).map(|()| None)
                }
                LookWrite::KeepServer { server, read, wait } => {
                    keep_server_in(transaction, apex, server, read, wait).map(|()| None)
                }
                LookWrite::KeepLost { read, wait } => {
                    keep_lost_in(transaction, apex, read, wait).map(|()| None)
                }
                LookWrite::PutWait {
                    wait,
                    expect,
                    ds_ttl,
                } => put_in(transaction, wait, expect, ds_ttl).map(Some),
                LookWrite::EndWait { expect, ready, at } => {
                    end_in(transaction, expect, ready, at).map(|()| None)
                }
                LookWrite::WithdrawReady { key, wait, expect } => {
                    withdraw_in(transaction, key, wait, expect)
                }
                LookWrite::DropReady { key } => unready(transaction, apex, key).map(|_| None),
                LookWrite::KeepZsk { key_file, zsk, now } => {
                    zsk_in(transaction, apex, key_file, zsk, now).map(|_| None)
                }
            }
        })
    }
}

/// Refuse an apex that is not served signed since the time that `seen` names, that is held where `seen`
/// asks that it is not, or for whose rollover a person said something since.
fn seen_stands(
    transaction: &Transaction<'_>,
    apex: &[u8],
    seen: ApexSeen<'_>,
) -> Result<(), StoreError> {
    let found: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed WHERE apex = ?1 AND since = ?2)
                 AND (NOT ?3 OR NOT EXISTS (SELECT 1 FROM signing_holds WHERE apex = ?1))",
            params![apex, seen.since.value(), seen.unheld],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    if !found {
        return Err(StoreError::SigningStale {
            what: "zone that is served signed",
        });
    }
    match seen.said {
        Some(said) => rests_on::said(transaction, apex, said),
        None => Ok(()),
    }
}

fn put_in(
    transaction: &Transaction<'_>,
    wait: &SigningWait,
    expect: Option<&SigningWait>,
    ds_ttl: DsTtlSeen,
) -> Result<u64, StoreError> {
    standing(transaction, &wait.apex, wait.kind, expect)?;
    if expect.is_none() {
        keyed(transaction, wait)?;
    }
    let revision = write_wait(transaction, wait)?;
    if ds_ttl.is_seen() {
        saw_ttl(transaction, &wait.apex, ds_ttl)?;
        counted_parents(transaction)?;
    }
    Ok(revision)
}

fn end_in(
    transaction: &Transaction<'_>,
    expect: &SigningWait,
    ready: Option<[u8; 32]>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    standing(transaction, &expect.apex, expect.kind, Some(expect))?;
    if ready.is_some() && expect.kind != WaitKind::Dnskey {
        return Err(StoreError::SigningStale {
            what: "kind of the wait",
        });
    }
    transaction
        .execute(
            "DELETE FROM signing_waits WHERE apex = ?1 AND kind = ?2",
            params![expect.apex, expect.kind.word()],
        )
        .map_err(|error| StoreError::failed("ending a wait", &error))?;
    if let Some(key) = ready {
        transaction
            .execute(
                "UPDATE served_signed SET ds_ready = ?2, ds_ready_at = ?3 WHERE apex = ?1",
                params![expect.apex, key, now.value()],
            )
            .map_err(|error| StoreError::failed("ending a wait", &error))?;
    }
    Ok(())
}

fn withdraw_in(
    transaction: &Transaction<'_>,
    key: [u8; 32],
    wait: &SigningWait,
    expect: Option<&SigningWait>,
) -> Result<Option<u64>, StoreError> {
    if wait.kind != WaitKind::Dnskey {
        return Err(StoreError::SigningStale {
            what: "kind of the wait",
        });
    }
    if !unready(transaction, &wait.apex, key)? {
        return Ok(None);
    }
    keyed(transaction, wait)?;
    standing(transaction, &wait.apex, wait.kind, expect)?;
    write_wait(transaction, wait).map(Some)
}

fn saw_in(transaction: &Transaction<'_>, look: &ParentLook<'_>) -> Result<(), StoreError> {
    saw_ttl(transaction, look.apex, look.ds_ttl)?;
    let mut total = server_rows(transaction)?;
    let mut lost = look.cut;
    for server in look.named {
        lost |= !sighted(transaction, look.apex, *server, look.begun, &mut total)?;
    }
    if lost {
        set_lost(transaction, look.apex, Some(look.begun))?;
    }
    counted_parents(transaction)
}

fn keep_server_in(
    transaction: &Transaction<'_>,
    apex: &[u8],
    server: SocketAddr,
    read: RunningWait,
    wait: Option<RunningWait>,
) -> Result<(), StoreError> {
    let written = match wait {
        Some(wait) => transaction.execute(
            "UPDATE signing_servers SET restore_id = ?8, proved_ms = ?9, boot_id = ?10,
                 boot_ms = ?11
             WHERE apex = ?1 AND address = ?2 AND port = ?3 AND restore_id IS ?4
                 AND proved_ms = ?5 AND boot_id = ?6 AND boot_ms = ?7",
            params![
                apex,
                octets_of(server.ip()),
                server.port(),
                read.restore.map(RestoreId::octets),
                column(read.proved_ms),
                read.boot_id,
                column(read.boot_ms),
                wait.restore.map(RestoreId::octets),
                column(wait.proved_ms),
                wait.boot_id,
                column(wait.boot_ms),
            ],
        ),
        None => transaction.execute(
            "DELETE FROM signing_servers
             WHERE apex = ?1 AND address = ?2 AND port = ?3 AND restore_id IS ?4
                 AND proved_ms = ?5 AND boot_id = ?6 AND boot_ms = ?7",
            params![
                apex,
                octets_of(server.ip()),
                server.port(),
                read.restore.map(RestoreId::octets),
                column(read.proved_ms),
                read.boot_id,
                column(read.boot_ms),
            ],
        ),
    };
    let written =
        written.map_err(|error| StoreError::failed("keeping the wait of a server", &error))?;
    match written {
        0 => Err(StoreError::SigningStale {
            what: "wait of a server",
        }),
        _ => Ok(()),
    }
}

fn keep_lost_in(
    transaction: &Transaction<'_>,
    apex: &[u8],
    read: RunningWait,
    wait: Option<RunningWait>,
) -> Result<(), StoreError> {
    let written = transaction
        .execute(
            "UPDATE signing_parent SET lost_restore_id = ?6, lost_proved_ms = ?7,
                 lost_boot_id = ?8, lost_boot_ms = ?9
             WHERE apex = ?1 AND lost_restore_id IS ?2 AND lost_proved_ms = ?3
                 AND lost_boot_id = ?4 AND lost_boot_ms = ?5",
            params![
                apex,
                read.restore.map(RestoreId::octets),
                column(read.proved_ms),
                read.boot_id,
                column(read.boot_ms),
                wait.and_then(|wait| wait.restore.map(RestoreId::octets)),
                wait.map(|wait| column(wait.proved_ms)),
                wait.map(|wait| wait.boot_id),
                wait.map(|wait| column(wait.boot_ms)),
            ],
        )
        .map_err(|error| StoreError::failed("marking a list of servers", &error))?;
    match written {
        0 => Err(StoreError::SigningStale {
            what: "mark of a list of servers",
        }),
        _ => Ok(()),
    }
}

/// Write the row of `wait` under a new revision, and give that number.
fn write_wait(transaction: &Transaction<'_>, wait: &SigningWait) -> Result<u64, StoreError> {
    let revision = next_revision(transaction)?;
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
}

/// A number of a wait for its column: a number that does not fit is the largest one.
fn column(number: u64) -> i64 {
    i64::try_from(number).unwrap_or(i64::MAX)
}

/// Refuse an apex that is not served signed: the end of its signing deleted what a look keeps, and
/// a look that began before it writes nothing back.
fn served(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    let found: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed WHERE apex = ?1)",
            params![apex],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    match found {
        true => Ok(()),
        false => Err(StoreError::SigningStale {
            what: "zone that is served signed",
        }),
    }
}

/// Refuse a new row of a wait where the zone is served with another key file than the one that the
/// wait was made for: another file was committed between the read of the caller and this write.
fn keyed(transaction: &Transaction<'_>, wait: &SigningWait) -> Result<(), StoreError> {
    let same: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed WHERE apex = ?1 AND key IS ?2)",
            params![wait.apex, wait.key_identity],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    match same {
        true => Ok(()),
        false => Err(StoreError::SigningStale {
            what: "key file of the zone",
        }),
    }
}

/// Take the end of the first DS wait with `key` off the zone, and say whether it was there.
fn unready(transaction: &Transaction<'_>, apex: &[u8], key: [u8; 32]) -> Result<bool, StoreError> {
    transaction
        .execute(
            "UPDATE served_signed SET ds_ready = NULL, ds_ready_at = NULL
             WHERE apex = ?1 AND ds_ready = ?2",
            params![apex, key],
        )
        .map(|cleared| cleared > 0)
        .map_err(|error| StoreError::failed("taking back a wait that ended", &error))
}

/// A number for a write of a wait, which no write took before.
fn next_revision(transaction: &Transaction<'_>) -> Result<u64, StoreError> {
    let next: i64 = transaction
        .query_row(
            "UPDATE store SET wait_revision = wait_revision + 1 WHERE one = 1
             RETURNING wait_revision",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("writing a wait", &error))?;
    Ok(u64::try_from(next).unwrap_or(u64::MAX))
}

/// What of the row of a wait says that it is still the row that a caller read.
type Held = (i64, i64, Option<Vec<u8>>, Option<u32>, Option<Vec<u8>>);

/// Refuse where the row of the wait of `apex` and `kind` is not `expect`: another write of it,
/// another goal, key, serial or restore, a row that is gone, or a row where none was read.
pub(super) fn standing(
    transaction: &Transaction<'_>,
    apex: &[u8],
    kind: WaitKind,
    expect: Option<&SigningWait>,
) -> Result<(), StoreError> {
    let found: Option<Held> = transaction
        .query_row(
            "SELECT revision, goal, key_identity, serial, restore_id FROM signing_waits
             WHERE apex = ?1 AND kind = ?2",
            params![apex, kind.word()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a wait", &error))?;
    let held = |wait: &SigningWait| -> Held {
        (
            column(wait.revision),
            column(wait.goal),
            wait.key_identity.map(Vec::from),
            wait.serial,
            wait.restore.map(|id| id.octets().to_vec()),
        )
    };
    let same_row = expect.is_none_or(|wait| wait.apex == apex && wait.kind == kind);
    match same_row && found == expect.map(held) {
        true => Ok(()),
        false => Err(StoreError::SigningStale { what: "wait" }),
    }
}

/// Keep the larger TTL of the DS sets of `apex` in its row of the parent, and that a TTL is not known.
/// Nothing takes that mark away before the end of signing.
pub(super) fn saw_ttl(
    transaction: &Transaction<'_>,
    apex: &[u8],
    ttl: DsTtlSeen,
) -> Result<(), StoreError> {
    parent_row(transaction, apex)?;
    transaction
        .prepare_cached(
            "UPDATE signing_parent SET largest_ds_ttl =
                 MAX(COALESCE(largest_ds_ttl, ?2), COALESCE(?2, largest_ds_ttl)),
                 ttl_unknown = MAX(ttl_unknown, ?3)
             WHERE apex = ?1",
        )
        .and_then(|mut statement| statement.execute(params![apex, ttl.largest, ttl.is_unknown]))
        .map(drop)
        .map_err(|error| StoreError::failed("keeping a look", &error))
}

/// How many addresses of all parents are kept.
pub(super) fn server_rows(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    let count: i64 = transaction
        .query_row("SELECT COUNT(*) FROM signing_servers", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("counting the tables of the signing", &error))?;
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

fn counted_parents(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    counted(
        transaction,
        "signing_parent",
        "parents",
        super::MAX_SIGNED_ROWS,
    )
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
/// `total` is the number of the addresses of all parents, which [`server_rows`] counted and each
/// new row raises.
pub(super) fn sighted(
    transaction: &Transaction<'_>,
    apex: &[u8],
    server: SocketAddr,
    wait: RunningWait,
    total: &mut usize,
) -> Result<bool, StoreError> {
    let failed = |error: rusqlite::Error| StoreError::failed("keeping a look", &error);
    let (held, of_apex): (bool, i64) = transaction
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM signing_servers WHERE apex = ?1 AND address = ?2
                 AND port = ?3),
             (SELECT COUNT(*) FROM signing_servers WHERE apex = ?1)",
        )
        .and_then(|mut statement| {
            statement.query_row(
                params![apex, octets_of(server.ip()), server.port()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .map_err(failed)?;
    let full = usize::try_from(of_apex).unwrap_or(usize::MAX) >= MAX_SERVERS_OF_APEX
        || *total >= MAX_SERVER_ROWS;
    if !held && full {
        return Ok(false);
    }
    transaction
        .prepare_cached(
            "INSERT OR REPLACE INTO signing_servers
                 (apex, address, port, restore_id, proved_ms, boot_id, boot_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .and_then(|mut statement| {
            statement.execute(params![
                apex,
                octets_of(server.ip()),
                server.port(),
                wait.restore.map(RestoreId::octets),
                column(wait.proved_ms),
                wait.boot_id,
                column(wait.boot_ms),
            ])
        })
        .map_err(failed)?;
    if !held {
        *total = total.saturating_add(1);
    }
    Ok(true)
}
