//! What a rollover keeps beside its waits: the goal of the zone, and what a person stated for one step
//! of it.
//!
//! A goal has a number that the store gives once, also after the row is gone. A wait and a fact name
//! the number of their goal, so none of them counts for a later one. They all end together: at
//! another key file, at the end of signing and at a restore ([`step_ended`]).

use std::net::SocketAddr;

use dns_proto::Serial;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use tadoru_core::{CommandId, UnixSeconds};

use super::looks::octets_of;
use super::{
    Cleanup, DecisionEnd, DecisionHead, DecisionKind, DecisionResult, MAX_FACTS,
    MAX_SERVERS_OF_APEX, MAX_ZONE_ID, Permission, SignedFact, SigningBasis, SigningTarget,
    StoredTarget, TargetRollover, TargetRow, TargetState, decide, read,
};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, apex_text};

/// The twelfth migration of the part `serials`: the goal of a rollover, what a person stated for a step
/// of it, a DS set whose TTL is not known, and the word `said` of a decision. SQLite changes no CHECK
/// in place, so the table of the decisions is made again with each of its rows.
pub(in crate::witness) const MIGRATION_12: &str = "
    -- The last number that a goal or a stated fact took, so no later one has it again.
    ALTER TABLE store ADD COLUMN rollover_goal INTEGER NOT NULL DEFAULT 0
        CHECK (rollover_goal >= 0);

    -- Where the rollover of an apex goes. No row: nothing says it.
    CREATE TABLE signing_rollovers (
        apex   BLOB    PRIMARY KEY,
        name   TEXT    NOT NULL,
        choice TEXT    NOT NULL CHECK (choice IN ('finish', 'cancel')),
        goal   INTEGER NOT NULL CHECK (goal >= 1),
        -- When it was chosen, by the wall clock, for a person.
        since  INTEGER NOT NULL
    ) STRICT;

    -- What a person stated for one step: that the server at an address is current, or that the
    -- parent names the key that stays and no other one.
    CREATE TABLE signing_facts (
        apex         BLOB    NOT NULL,
        fact         TEXT    NOT NULL CHECK (fact IN ('server', 'parent')),
        -- The server. An empty address and the port 0 for the parent.
        address      BLOB    NOT NULL,
        port         INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
        -- The step: the key file, the version that brought it, and the goal, or 0 for no goal.
        key_identity BLOB    NOT NULL CHECK (length(key_identity) = 32),
        serial       INTEGER NOT NULL CHECK (serial BETWEEN 0 AND 4294967295),
        goal         INTEGER NOT NULL CHECK (goal >= 0),
        -- The number of this fact, from the counter of the goals.
        number       INTEGER NOT NULL CHECK (number >= 1),
        -- When it was stated, by the wall clock, for a person.
        stated_at    INTEGER NOT NULL,
        PRIMARY KEY (apex, fact, address, port),
        CHECK (fact <> 'server' OR (length(address) IN (4, 16) AND port >= 1)),
        CHECK (fact <> 'parent' OR (length(address) = 0 AND port = 0))
    ) STRICT;

    -- Whether a DS set of the apex was seen whose TTL is not known. An older build kept no such
    -- mark, so a row with no TTL gets it.
    ALTER TABLE signing_parent ADD COLUMN ttl_unknown INTEGER NOT NULL DEFAULT 0
        CHECK (ttl_unknown IN (0, 1));
    UPDATE signing_parent SET ttl_unknown = 1 WHERE largest_ds_ttl IS NULL;

    -- The identity of the key file with which this node started a rollover of the ZSK, while that
    -- file is the one in `key`.
    ALTER TABLE served_signed ADD COLUMN started BLOB
        CHECK (started IS NULL OR length(started) = 32);

    -- What the end of a target does to the rollover of its apex: it starts the one of a key that the
    -- parent names, or the one of a ZSK, it cancels the one of a ZSK, or it ends the one of the key that
    -- the parent names. The key whose first DS wait is over with that end.
    ALTER TABLE signing_targets ADD COLUMN rollover TEXT
        CHECK (rollover IS NULL OR rollover IN ('start', 'start-zsk', 'cancel-zsk', 'end'));
    ALTER TABLE signing_targets ADD COLUMN ready_key BLOB
        CHECK (ready_key IS NULL OR (length(ready_key) = 32 AND rollover IS 'end'));

    CREATE TABLE signing_decisions_new (
        command         TEXT    PRIMARY KEY CHECK (length(command) BETWEEN 1 AND 128),
        kind            TEXT    NOT NULL
            CHECK (kind IN ('generation', 'keys', 'leave', 'release', 'said')),
        restore_id      BLOB    CHECK (restore_id IS NULL OR length(restore_id) = 16),
        revision        INTEGER CHECK (revision IS NULL OR revision >= 0),
        revision_before INTEGER CHECK (revision_before IS NULL OR revision_before >= 0),
        decided_at      INTEGER NOT NULL,
        result          TEXT    CHECK (result IS NULL OR result IN ('applied', 'failed', 'void')),
        problem         TEXT    CHECK (problem IS NULL OR length(problem) <= 1024),
        ended_at        INTEGER,
        -- Whether the change of a decision that a restore ended was made. NULL: nothing says it.
        made            INTEGER CHECK (made IS NULL OR (made IN (0, 1) AND result IS 'void')),
        CHECK ((kind = 'generation') = (revision IS NOT NULL)),
        CHECK (revision IS NOT NULL OR revision_before IS NULL),
        CHECK ((result IS NULL) = (ended_at IS NULL)),
        CHECK (result IS NOT NULL OR problem IS NULL)
    ) STRICT;
    INSERT INTO signing_decisions_new (
        command, kind, restore_id, revision, revision_before, decided_at, result, problem,
        ended_at, made
    ) SELECT
        command, kind, restore_id, revision, revision_before, decided_at, result, problem,
        ended_at, made
    FROM signing_decisions;
    DROP TABLE signing_decisions;
    ALTER TABLE signing_decisions_new RENAME TO signing_decisions;
";

/// The thirteenth migration of the part `serials`: what a statement about the parent covers. An older
/// row counts for the DS records alone. No build of version 12 writes a statement, so no wait of an older
/// part rests on one.
pub(in crate::witness) const MIGRATION_13: &str = "
    -- Whether the statement about the parent is also about the name servers that it names.
    ALTER TABLE signing_facts ADD COLUMN names_servers INTEGER NOT NULL DEFAULT 0
        CHECK (names_servers = 0 OR (names_servers = 1 AND fact = 'parent'));
";

/// Where a rollover goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalChoice {
    /// The new key replaces the old one.
    Finish,
    /// The old key stays, and the new one goes.
    Cancel,
}

/// The goal of the rollover of an apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningRollover {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub choice: GoalChoice,
    /// The number of the goal, which the store gives. It gives no number twice.
    pub goal: u64,
    pub since: UnixSeconds,
}

/// What a person can state for one step of a rollover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaidFact {
    /// The server at this address serves the version of the step.
    Server(SocketAddr),
    /// The parent names the key that stays and no other one.
    Parent {
        /// Each server that the parent names for the zone has both keys. A person who looked at the DS
        /// records alone does not state it.
        names_servers: bool,
    },
}

/// What a person stated for one step of the rollover of an apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningFact {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub fact: SaidFact,
    /// The step: the key file, the serial of the version that brought it, and the goal, or 0 for no
    /// goal.
    pub key_identity: [u8; 32],
    pub serial: u32,
    pub goal: u64,
    /// The number of this fact, from the counter of the goals.
    pub number: u64,
    pub at: UnixSeconds,
}

impl GoalChoice {
    fn word(self) -> &'static str {
        match self {
            Self::Finish => "finish",
            Self::Cancel => "cancel",
        }
    }
}

impl SaidFact {
    /// The columns `fact`, `address`, `port` and `names_servers`.
    fn cells(self) -> (&'static str, Vec<u8>, u16, bool) {
        match self {
            Self::Server(at) => ("server", octets_of(at.ip()), at.port(), false),
            Self::Parent { names_servers } => ("parent", Vec::new(), 0, names_servers),
        }
    }
}

/// What a person says about the step of a rollover that the person saw, under one audited command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaidStep<'a> {
    pub command: &'a CommandId,
    /// The id of the audit row of the override.
    pub audit: [u8; 16],
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    pub zone_id: &'a str,
    /// The step: the key file, the serial of the version that brought it, or `None` for no version yet, and
    /// the number of the goal, or 0 for no goal.
    pub key_identity: [u8; 32],
    pub serial: Option<Serial>,
    pub goal: u64,
}

impl SerialWitness {
    /// Give the rollover of `said` the goal `choice`, at `now`, in one transaction with its receipt, and
    /// say its number. What a person stated about the step goes, and no wait of the goal from before
    /// counts for the new one.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, or where the step is another one
    /// than the person saw. [`StoreError::SigningRefused`] while the facts of the signing are lost, for a
    /// command that the store holds, for an id of the zone that is empty or past its limit, and for an
    /// apex that a decision owes. [`StoreError::SigningFull`]
    /// past a limit. Each writes nothing.
    pub fn choose_goal(
        &self,
        said: &SaidStep<'_>,
        choice: GoalChoice,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            may_say(transaction, said, basis)?;
            delete(
                transaction,
                "signing_facts",
                " WHERE apex = ?1",
                params![said.apex],
            )?;
            let goal = chosen(transaction, said.apex, choice, now)?;
            receipt(transaction, said, basis, now)?;
            Ok(goal)
        })
    }

    /// Keep that a person stated `fact` about the step of `said`, at `now`, in one transaction with its
    /// receipt, and say its number. A fact that was stated for this step already keeps its number and its
    /// time, so a step that rests on it goes on. A statement about the parent that covers more than the one
    /// before takes its place, with a new number. One about an earlier step of the apex goes.
    ///
    /// # Errors
    ///
    /// Those of [`Self::choose_goal`], and [`StoreError::SigningRefused`] while no version has the key
    /// file. The limits are one more than the servers of an apex, and
    /// [`MAX_FACTS`] for all.
    pub fn state_fact(
        &self,
        said: &SaidStep<'_>,
        fact: SaidFact,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<u64, StoreError> {
        self.signing_write(Length::Short, |transaction| {
            let serial = may_state(transaction, said, basis)?;
            let step = params![said.apex, said.key_identity, serial, said.goal];
            let of_another = " WHERE apex = ?1 AND (key_identity, serial, goal) <> (?2, ?3, ?4)";
            delete(transaction, "signing_facts", of_another, step)?;
            let (word, address, port, names_servers) = fact.cells();
            let stands: Option<u64> = transaction
                .query_row(
                    "SELECT number FROM signing_facts
                     WHERE apex = ?1 AND fact = ?2 AND address = ?3 AND port = ?4
                         AND names_servers >= ?5",
                    params![said.apex, word, address, port, names_servers],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| StoreError::failed("reading the statements", &error))?;
            if let Some(number) = stands {
                receipt(transaction, said, basis, now)?;
                return Ok(number);
            }
            let number = next_number(transaction)?;
            transaction
                .execute(
                    "INSERT OR REPLACE INTO signing_facts (apex, fact, address, port, key_identity,
                                                           serial, goal, number, stated_at,
                                                           names_servers)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        said.apex,
                        word,
                        address,
                        port,
                        said.key_identity,
                        serial,
                        said.goal,
                        number,
                        now.value(),
                        names_servers
                    ],
                )
                .map_err(|error| StoreError::failed("keeping a statement", &error))?;
            for (limit, of) in [
                (MAX_SERVERS_OF_APEX + 1, "WHERE apex = ?1"),
                (MAX_FACTS, "WHERE ?1 IS NOT NULL"),
            ] {
                let count: usize = transaction
                    .query_row(
                        &format!("SELECT COUNT(*) FROM signing_facts {of}"),
                        params![said.apex],
                        |row| row.get(0),
                    )
                    .map_err(|error| StoreError::failed("counting the statements", &error))?;
                if count > limit {
                    let what = "statements about servers";
                    return Err(StoreError::SigningFull { what, count, limit });
                }
            }
            receipt(transaction, said, basis, now)?;
            Ok(number)
        })
    }

    /// Write the receipt of a statement that counts for nothing, at `now`. It refuses what
    /// [`Self::state_fact`] refuses for the step of `said`, and it keeps no fact.
    ///
    /// # Errors
    ///
    /// Those of [`Self::choose_goal`], and [`StoreError::SigningRefused`] while no version has the key
    /// file.
    pub fn state_nothing(
        &self,
        said: &SaidStep<'_>,
        basis: &SigningBasis,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        self.signing_write(Length::Short, |transaction| {
            may_state(transaction, said, basis)?;
            receipt(transaction, said, basis, now)
        })
    }
}

/// [`may_say`] for a statement, with the serial of the version that brought the step.
fn may_state(
    transaction: &Transaction<'_>,
    said: &SaidStep<'_>,
    basis: &SigningBasis,
) -> Result<u32, StoreError> {
    may_say(transaction, said, basis)?;
    said.serial.map(Serial::value).ok_or_else(|| {
        decide::refusal(
            said.command,
            said.apex,
            "no version of the zone has the key file yet, so no server can show it",
        )
    })
}

/// Refuse where the person of `said` saw another step than the one that stands, or where something else
/// is under way at its apex.
pub(super) fn may_say(
    transaction: &Transaction<'_>,
    said: &SaidStep<'_>,
    basis: &SigningBasis,
) -> Result<(), StoreError> {
    decide::stands(transaction, basis)?;
    let refused = |problem: &str| Err(decide::refusal(said.command, said.apex, problem));
    if basis.lost.is_some() {
        return refused("the facts of the signing are lost, and a start holds each zone first");
    }
    if said.zone_id.is_empty() || said.zone_id.len() > MAX_ZONE_ID {
        return refused("the id of the zone is empty or past its limit");
    }
    if read::head(transaction, said.command)?.is_some() {
        return refused("the store holds a decision of this command already");
    }
    if decide::is_owed(transaction, said.apex)? {
        return refused("another open decision owes a target of the apex");
    }
    let is_step: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM served_signed
                 WHERE apex = ?1 AND key = ?2 AND brought IS ?3)",
            params![said.apex, said.key_identity, said.serial.map(Serial::value)],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading what is served signed", &error))?;
    match is_step && goal_of(transaction, said.apex)? == said.goal {
        true => Ok(()),
        false => Err(StoreError::SigningStale {
            what: "step of the rollover",
        }),
    }
}

/// The number of the goal of `apex`, or 0 for none.
pub(super) fn goal_of(connection: &Connection, apex: &[u8]) -> Result<u64, StoreError> {
    connection
        .query_row(
            "SELECT goal FROM signing_rollovers WHERE apex = ?1",
            params![apex],
            |row| row.get(0),
        )
        .optional()
        .map(Option::unwrap_or_default)
        .map_err(|error| StoreError::failed("reading the goal of a rollover", &error))
}

/// Write the receipt of `said`: a decision that is written ended.
pub(super) fn receipt(
    transaction: &Transaction<'_>,
    said: &SaidStep<'_>,
    basis: &SigningBasis,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let head = DecisionHead {
        command: said.command.clone(),
        kind: DecisionKind::Said,
        restore: basis.restore,
        decided_at: now,
        end: None,
    };
    let end = DecisionEnd {
        result: DecisionResult::Applied,
        at: now,
        problem: None,
        made: None,
    };
    decide::insert_head(transaction, &head, Some(&end))?;
    let target = SigningTarget {
        apex: said.apex.to_vec(),
        zone_id: Some(said.zone_id.to_owned()),
        base: None,
        row: TargetRow::Stays,
        fact: SignedFact::Keep,
        ends_hold: None,
        source: None,
        key_before: None,
        key_after: None,
        frames: None,
        end: None,
        permission: Some(Permission::asked(said.audit)),
        retired_name: None,
        key_note: None,
        rollover: None,
    };
    let stored = StoredTarget {
        target,
        state: TargetState::Done,
        cleanup: Cleanup::None,
        problem: None,
    };
    decide::insert_target(transaction, said.command.as_str(), &stored)?;
    decide::within_limits(transaction)
}

/// The next number of a goal, of a stated fact or of a stated list. The store gives none twice.
pub(super) fn next_number(transaction: &Transaction<'_>) -> Result<u64, StoreError> {
    transaction
        .query_row(
            "UPDATE store SET rollover_goal = rollover_goal + 1 RETURNING rollover_goal",
            [],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("counting the goals", &error))
}

/// Write the goal `choice` of `apex` with its own number.
fn chosen(
    transaction: &Transaction<'_>,
    apex: &[u8],
    choice: GoalChoice,
    now: UnixSeconds,
) -> Result<u64, StoreError> {
    let goal = next_number(transaction)?;
    let name = apex_text(apex).unwrap_or_default();
    transaction
        .execute(
            "INSERT OR REPLACE INTO signing_rollovers (apex, name, choice, goal, since)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![apex, name, choice.word(), goal, now.value()],
        )
        .map(|_| goal)
        .map_err(|error| StoreError::failed("writing the goal of a rollover", &error))
}

/// The key file of the step `step` is the one of `apex` now. The caller ended the step from before,
/// which had the goal `goal`, or 0 for none.
pub(super) fn settled(
    transaction: &Transaction<'_>,
    apex: &[u8],
    step: TargetRollover,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let written = match step {
        TargetRollover::Start => {
            return chosen(transaction, apex, GoalChoice::Finish, now).map(drop);
        }
        TargetRollover::StartZsk => transaction.execute(
            "UPDATE served_signed SET started = key WHERE apex = ?1",
            params![apex],
        ),
        // Each resolver that knows the zone took the key that stays from the parent already.
        TargetRollover::End { ready: Some(key) } => transaction.execute(
            "UPDATE served_signed SET ds_ready = ?2, ds_ready_at = ?3 WHERE apex = ?1",
            params![apex, key, now.value()],
        ),
        // The ZSK that stays is due again after its whole time only, or the next look starts the same
        // rollover again.
        TargetRollover::CancelZsk => transaction.execute(
            "UPDATE served_signed SET zsk_since = ?2 WHERE apex = ?1 AND zsk IS NOT NULL",
            params![apex, now.value()],
        ),
        TargetRollover::End { ready: None } => return Ok(()),
    };
    written
        .map(drop)
        .map_err(|error| StoreError::failed("settling a step of a rollover", &error))
}

/// Delete each wait, the goal and each stated fact of `apex`, because the step that they are about is
/// over. The counters of the store stay.
pub(super) fn step_ended(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    ended(transaction, " WHERE apex = ?1", params![apex])
}

/// [`step_ended`] for every apex.
pub(super) fn every_step_ended(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    ended(transaction, "", [])
}

fn ended(
    transaction: &Transaction<'_>,
    of: &str,
    values: impl rusqlite::Params + Copy,
) -> Result<(), StoreError> {
    for table in ["signing_waits", "signing_rollovers", "signing_facts"] {
        delete(transaction, table, of, values)?;
    }
    Ok(())
}

fn delete(
    transaction: &Transaction<'_>,
    table: &str,
    of: &str,
    values: impl rusqlite::Params,
) -> Result<(), StoreError> {
    transaction
        .execute(&format!("DELETE FROM {table}{of}"), values)
        .map(drop)
        .map_err(|error| StoreError::failed("ending a step of a rollover", &error))
}
