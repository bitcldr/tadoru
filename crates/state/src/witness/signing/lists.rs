//! The list of the servers of a zone, as a person stated it, for a zone that no parent delegates.
//!
//! The list is about the apex and not about one step of a rollover. So a new key file and a new goal
//! leave it, and the end of the signing and a restore delete it. A look that sees a server outside the
//! list, or a parent, makes it void. The row stays then, so a person can see why it counts no more.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::UnixSeconds;

use super::rollovers::{SaidStep, may_say, next_number, receipt};
use super::{MAX_SERVERS_OF_APEX, SigningBasis, decide};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness};

/// The fourteenth migration of the part `serials`: the stated lists of servers.
pub(in crate::witness) const MIGRATION_14: &str = "
    -- One row for each apex: a person stated that these servers have the zone, and no other one, and
    -- that no parent names a server of it.
    CREATE TABLE signing_lists (
        apex      BLOB    PRIMARY KEY,
        -- Each address with its port, in order and each once, with one space between two.
        servers   TEXT    NOT NULL CHECK (length(servers) BETWEEN 1 AND 4096),
        -- The number of this statement, from the counter of the goals.
        number    INTEGER NOT NULL CHECK (number >= 1),
        -- When it was stated, by the wall clock, for a person.
        stated_at INTEGER NOT NULL,
        -- Whether a later look saw that the list does not hold.
        void      INTEGER NOT NULL CHECK (void IN (0, 1))
    ) STRICT;
";

/// The octets of the text of a list. The addresses of [`MAX_SERVERS_OF_APEX`] servers fit in it.
pub(super) const MAX_LIST: usize = 4096;

/// The list of the servers of an apex, as a person stated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatedList {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub servers: BTreeSet<SocketAddr>,
    /// The number of this statement, from the counter of the goals. It never comes back.
    pub number: u64,
    pub at: UnixSeconds,
    /// Whether a later look saw that the list does not hold. A void one counts for nothing.
    pub is_void: bool,
}

/// `at` with no scope and no flow, which are no part of what a look compares.
fn plain(at: SocketAddr) -> SocketAddr {
    SocketAddr::new(at.ip(), at.port())
}

/// The text of the column `servers`.
fn text_of(servers: &BTreeSet<SocketAddr>) -> String {
    let each: Vec<String> = servers.iter().map(SocketAddr::to_string).collect();
    each.join(" ")
}

/// The servers in `text`, or `None` where no write of this build makes that text.
pub(super) fn servers_in(text: &str) -> Option<BTreeSet<SocketAddr>> {
    let each = text.split(' ').map(|one| one.parse().map(plain));
    let servers: BTreeSet<SocketAddr> = each.collect::<Result<_, _>>().ok()?;
    let fits = servers.len() <= MAX_SERVERS_OF_APEX && servers.iter().all(|at| at.port() != 0);
    (fits && text_of(&servers) == text).then_some(servers)
}

impl SerialWitness {
    /// Keep that a person stated `servers` as all the servers of the zone of `said`, at `now`, in one
    /// transaction with the receipt, and say the number of the statement. The list takes the place of
    /// the one before. The same list keeps its number and its time while it is not void.
    ///
    /// # Errors
    ///
    /// Those of [`Self::choose_goal`]. [`StoreError::SigningRefused`] for a list with no server, or with
    /// the port 0. [`StoreError::SigningFull`] for more than [`MAX_SERVERS_OF_APEX`] servers.
    pub fn state_list(
        &self,
        said: &SaidStep<'_>,
        servers: &[SocketAddr],
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        let servers: BTreeSet<SocketAddr> = servers.iter().copied().map(plain).collect();
        self.signing_write(Length::Short, |transaction| {
            may_say(transaction, said, basis)?;
            if servers.is_empty() || servers.iter().any(|at| at.port() == 0) {
                let problem = "the list names no server, or a server with the port 0";
                return Err(decide::refusal(said.command, said.apex, problem));
            }
            if servers.len() > MAX_SERVERS_OF_APEX {
                return Err(StoreError::SigningFull {
                    what: "servers of one stated list",
                    count: servers.len(),
                    limit: MAX_SERVERS_OF_APEX,
                });
            }
            let text = text_of(&servers);
            let stands: Option<u64> = transaction
                .query_row(
                    "SELECT number FROM signing_lists WHERE apex = ?1 AND servers = ?2 AND void = 0",
                    params![said.apex, text],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| StoreError::failed("reading a stated list", &error))?;
            let number = match stands {
                Some(number) => number,
                None => {
                    let number = next_number(transaction)?;
                    transaction
                        .execute(
                            "INSERT OR REPLACE INTO signing_lists (apex, servers, number, stated_at, void)
                             VALUES (?1, ?2, ?3, ?4, 0)",
                            params![said.apex, text, number, now.value()],
                        )
                        .map_err(|error| StoreError::failed("keeping a stated list", &error))?;
                    number
                }
            };
            receipt(transaction, said, basis, now)?;
            Ok(number)
        })
    }

    /// Mark the stated list `number` of `apex` as void, because a look saw that it does not hold, and say
    /// whether this call wrote it. The row stays. Another list that a person stated after that look has
    /// another number, so it stands. The same list keeps its number, so this call marks it too.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands. It writes nothing.
    pub fn void_list(
        &self,
        basis: &SigningBasis,
        apex: &[u8],
        number: u64,
    ) -> Result<bool, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            decide::stands(transaction, basis)?;
            transaction
                .execute(
                    "UPDATE signing_lists SET void = 1 WHERE apex = ?1 AND number = ?2 AND void = 0",
                    params![apex, number],
                )
                .map(|written| written != 0)
                .map_err(|error| StoreError::failed("marking a stated list as void", &error))
        })
    }
}
