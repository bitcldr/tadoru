//! `leases.sqlite`: DHCP offers, leases, declines, and the DNS outbox.
//!
//! The shape only. Phase 13 builds the DHCP engine that fills it, and this is
//! here because the storage layout says which databases exist and because the
//! table shapes are what the rest of this phase was designed against
//! (`00-project/05-storage-layout.md`).
//!
//! One writer, which is the DHCP engine. `synchronous=FULL`, because losing the
//! last write means two machines are told to use one address.
//!
//! The outbox is the part worth reading now. A lease and the DNS record it asks
//! for cannot be written in one transaction, because they live in different
//! places: the lease is here and the record is a config generation. So the lease
//! and the **request** for the record commit together, and the request is retried
//! until the DNS side accepts it (`00-project/01-architecture.md`).
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::Connection;

use crate::error::StoreError;
use crate::open::{Durability, Migration, open};

/// The file name inside the state root.
pub const FILE: &str = "leases.sqlite";

/// Every migration, in order. Append only; never edit one that has shipped.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        -- One row per address this server has promised or handed out. The state
        -- says which it is, so an offer that was never taken up and a lease that
        -- is in use are one table and one uniqueness rule: an address is
        -- promised to one client at a time.
        CREATE TABLE leases (
            address     TEXT    PRIMARY KEY,
            -- The hardware address, as text, because that is what an operator
            -- reads and what a reservation in `dhcp.toml` is written with.
            mac         TEXT    NOT NULL,
            hostname    TEXT,
            -- Which scope it came from, so a scope that changes can find the
            -- leases it has to grandfather or refuse.
            scope       TEXT    NOT NULL,
            -- `offered`, `leased` or `declined`. Read back into a type, so a
            -- label this build does not know is a refusal rather than a default.
            state       TEXT    NOT NULL,
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL
        ) STRICT;

        CREATE INDEX leases_by_mac ON leases (mac);
        CREATE INDEX leases_by_expiry ON leases (expires_at);

        -- What the DNS side still has to be told. Written in the same
        -- transaction as the lease, acknowledged when the DNS command applies,
        -- and retried until then.
        CREATE TABLE dns_outbox (
            id          INTEGER PRIMARY KEY,
            address     TEXT    NOT NULL,
            hostname    TEXT    NOT NULL,
            -- `add` or `remove`. A lease that expires asks for the second.
            action      TEXT    NOT NULL,
            created_at  INTEGER NOT NULL,
            -- When the DNS side accepted it. Null means it is still owed.
            done_at     INTEGER
        ) STRICT;

        CREATE INDEX dns_outbox_owed ON dns_outbox (done_at, id);
    ",
}];

/// DHCP offers, leases, and what the DNS side is still owed.
#[derive(Debug)]
pub struct LeaseStore {
    #[allow(dead_code)]
    connection: Mutex<Connection>,
    path: PathBuf,
}

impl LeaseStore {
    /// Open it under the state root, creating and migrating as needed.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        let path = state_root.join(FILE);
        let connection = open(&path, Durability::Flush, MIGRATIONS)?;
        Ok(Self {
            connection: Mutex::new(connection),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// It opens, migrates, and opens again without running the migration twice.
    /// That is the whole of what this store promises until phase 13.
    #[test]
    fn it_opens_and_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let store = LeaseStore::open(dir.path()).unwrap();
        assert!(store.path().exists());

        let again = LeaseStore::open(dir.path()).expect("a second open is not a second migration");
        assert_eq!(again.path(), store.path());
    }

    /// An address is promised to one client at a time, which is the rule the
    /// whole store exists to keep.
    #[test]
    fn one_address_cannot_be_promised_twice() {
        let dir = tempfile::tempdir().unwrap();
        let store = LeaseStore::open(dir.path()).unwrap();
        let connection = store
            .connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let insert = |mac: &str| {
            connection.execute(
                "INSERT INTO leases (address, mac, scope, state, created_at, expires_at)
                 VALUES ('192.0.2.10', ?1, 'home', 'leased', 100, 200)",
                [mac],
            )
        };
        insert("aa:bb:cc:dd:ee:ff").unwrap();
        insert("11:22:33:44:55:66").expect_err("that address is taken");
    }
}
