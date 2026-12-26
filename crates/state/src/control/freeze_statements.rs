//! The statements of a freeze state, in the ledger.
//!
//! `tadoru zone journal settle-freeze` states, with the server stopped, that a zone whose freeze
//! state is not certain is not frozen, or is frozen at a serial. Each statement is a row of
//! `commands` of origin `api`, which the prune of the ledger keeps, and a row of
//! `freeze_statements` with the same id, which says what it states and which journal it binds.
//! The state of the row of `commands` is the settle of the statement: a start trusts a statement
//! whose command is `activated` alone.
//!
//! A statement that appends a freeze frame records its command at `received` first
//! ([`ControlStore::record_freeze_statement`]), and the recovery of a start settles it by the
//! digest of its id in the journal, as it settles a freeze. Every other statement writes no frame,
//! so it is written `activated` in one transaction ([`ControlStore::activate_freeze_statement`]).

use dns_proto::Serial;
use rusqlite::params;
use tadoru_core::{ChangeOrigin, CommandId, CommandState, UnixSeconds};

use super::{
    ControlStore, Facts, Length, MAX_TEXT, Outcome, not_a_record_change, read_one, truncated,
};
use crate::error::StoreError;

/// Migration 21 of the ledger.
pub(super) const MIGRATION_21: &str = "
    -- One row per statement of a freeze state. `journal` is NULL only for a zone whose journal is
    -- gone and of which the ledger records no journal. `bound` says whether the statement was made
    -- over a journal that read whole or over one that was gone: only a statement over a gone
    -- journal lifts the doubt of a gone journal. `serial` is set exactly for 'frozen-at'.
    CREATE TABLE freeze_statements (
        command   TEXT    PRIMARY KEY REFERENCES commands (id) ON DELETE CASCADE,
        zone      TEXT    NOT NULL CHECK (zone <> ''),
        journal   BLOB    CHECK (journal IS NULL OR length(journal) = 16),
        sequence  INTEGER NOT NULL CHECK (sequence >= 0),
        bound     TEXT    NOT NULL CHECK (bound IN ('read', 'gone')),
        statement TEXT    NOT NULL CHECK (statement IN ('not-frozen', 'frozen-at')),
        serial    INTEGER CHECK (serial IS NULL OR (serial >= 0 AND serial <= 4294967295)),
        actor     TEXT    NOT NULL CHECK (actor <> ''),
        at        INTEGER NOT NULL,
        CHECK ((statement = 'frozen-at') = (serial IS NOT NULL))
    ) STRICT;
    CREATE INDEX freeze_statements_by_zone ON freeze_statements (zone);
";

/// What an operator states of the freeze of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stated {
    /// No freeze stands.
    NotFrozen,
    /// The zone is frozen at this serial, the serial at the head of its journal.
    FrozenAt(Serial),
}

impl Stated {
    /// The word of the column `statement`.
    fn label(self) -> &'static str {
        match self {
            Self::NotFrozen => "not-frozen",
            Self::FrozenAt(_) => "frozen-at",
        }
    }

    /// The serial of the column `serial`.
    fn serial(self) -> Option<u32> {
        match self {
            Self::NotFrozen => None,
            Self::FrozenAt(serial) => Some(serial.value()),
        }
    }
}

/// What a statement was made over: a journal that the reading of the start read whole, or a
/// journal that is gone. The walk of the ledger takes either, and the doubt of a gone
/// journal takes a statement over a gone journal alone, so a statement over a journal that read
/// never lifts the doubt that its journal went later, with a freeze in it that came after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedOn {
    /// A journal that read whole.
    Read,
    /// A journal that is gone.
    Gone,
}

impl StatedOn {
    /// The word of the column `bound`.
    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Gone => "gone",
        }
    }
}

/// A statement to write: what it states of `zone`, the journal that it binds, and the sequence that
/// the rule of a lost journal counts for that journal from then on.
#[derive(Debug, Clone, Copy)]
pub struct FreezeStating<'a> {
    /// The identifier of the command, new for each run.
    pub command: &'a CommandId,
    /// The zone.
    pub zone: &'a str,
    /// The journal that the statement binds, or `None` for a gone journal of which the ledger
    /// records none.
    pub journal: Option<[u8; 16]>,
    /// The freeze frame of a `frozen-at`, or the head of the journal of a `not-frozen`.
    pub sequence: u64,
    /// What it was made over.
    pub on: StatedOn,
    /// What it states.
    pub stated: Stated,
    /// Who stated it: `uid:<n>`.
    pub actor: &'a str,
    /// The same person, for the audit: by which way, credential and address.
    pub by: &'a tadoru_core::Acting,
    /// When, in seconds since 1970.
    pub now: UnixSeconds,
}

/// A statement as the ledger holds it, with the state of its command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeStatement {
    pub command: CommandId,
    pub zone: String,
    pub journal: Option<[u8; 16]>,
    pub sequence: u64,
    pub on: StatedOn,
    pub stated: Stated,
    pub actor: String,
    pub at: UnixSeconds,
    /// The state of its command: `activated` for a statement that holds.
    pub state: CommandState,
}

impl ControlStore {
    /// Record the statement of a `frozen-at` that appends a freeze frame: its command at
    /// `received`, with its zone, and the statement, in one transaction. A repeated id writes
    /// nothing and answers with its row.
    pub fn record_freeze_statement(
        &self,
        statement: &FreezeStating<'_>,
    ) -> Result<Outcome<()>, StoreError> {
        self.write_statement(statement, CommandState::Received)
    }

    /// Record a statement that writes no frame, `activated`, in one transaction: its command with
    /// its zone, the statement, and the highest sequence of its journal raised to its sequence, so
    /// a journal that loses it reads as lost. No place is written: a freeze
    /// that stands keeps the command that wrote it. A repeated id writes nothing and answers with
    /// its row.
    pub fn activate_freeze_statement(
        &self,
        statement: &FreezeStating<'_>,
    ) -> Result<Outcome<()>, StoreError> {
        self.write_statement(statement, CommandState::Activated)
    }

    /// The transaction of both writes of a statement.
    fn write_statement(
        &self,
        statement: &FreezeStating<'_>,
        state: CommandState,
    ) -> Result<Outcome<()>, StoreError> {
        not_a_record_change(statement.command)?;
        if statement.zone.is_empty() || statement.actor.is_empty() {
            return Err(StoreError::refused(
                &"a statement of a freeze state names its zone and its actor",
            ));
        }
        let sequence = i64::try_from(statement.sequence)
            .map_err(|_| StoreError::refused(&"a sequence past what the ledger holds"))?;
        let failed = |error: rusqlite::Error| {
            StoreError::failed("recording a statement of a freeze state", &error)
        };
        let origin = ChangeOrigin::Api {
            user: statement.actor.to_string(),
        };
        let summary = match statement.stated {
            Stated::NotFrozen => {
                format!("zone journal settle-freeze {} not-frozen", statement.zone)
            }
            Stated::FrozenAt(serial) => format!(
                "zone journal settle-freeze {} frozen-at {serial}",
                statement.zone
            ),
        };
        let facts = Facts::of(statement.by)?;
        let finished = (state == CommandState::Activated).then_some(statement.now.value());
        self.queued(Length::Short, |transaction| {
        if let Some(existing) = read_one(transaction, statement.command)? {
            return Ok(Outcome::AlreadyRecorded(existing));
        }
        transaction
            .execute(
                "INSERT INTO commands
                   (id, origin, actor, summary, state, received_at, finished_at, actor_id, how,
                    credential, client, actor_name)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    statement.command.as_str(),
                    origin.label(),
                    truncated(statement.actor, MAX_TEXT),
                    truncated(&summary, MAX_TEXT),
                    state.label(),
                    statement.now.value(),
                    finished,
                    facts.id,
                    facts.how,
                    facts.credential,
                    facts.client,
                    facts.name,
                ],
            )
            .map_err(failed)?;
        transaction
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                params![statement.command.as_str(), statement.zone],
            )
            .map_err(failed)?;
        transaction
            .execute(
                "INSERT INTO freeze_statements
                   (command, zone, journal, sequence, bound, statement, serial, actor, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    statement.command.as_str(),
                    statement.zone,
                    statement.journal.as_ref().map(<[u8; 16]>::as_slice),
                    sequence,
                    statement.on.label(),
                    statement.stated.label(),
                    statement.stated.serial(),
                    truncated(statement.actor, MAX_TEXT),
                    statement.now.value(),
                ],
            )
            .map_err(failed)?;
        if state == CommandState::Activated
            && let Some(journal) = statement.journal
        {
            transaction
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                    params![journal.as_slice(), sequence],
                )
                .map_err(failed)?;
        }
        Ok(Outcome::Recorded(()))
        })
    }

    /// Whether the ledger holds any statement of zone `zone`, read from its own table alone: a
    /// statement whose command row is gone, as a ledger damaged by hand can leave one, counts too.
    pub fn holds_freeze_statement(&self, zone: &str) -> Result<bool, StoreError> {
        self.lock()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM freeze_statements WHERE zone = ?1)",
                params![zone],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the statements of a freeze state", &error))
    }

    /// Every statement of zone `zone`, oldest first, with the state of its command.
    pub fn freeze_statements_of(&self, zone: &str) -> Result<Vec<FreezeStatement>, StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed("reading the statements of a freeze state", &error)
        };
        let connection = self.lock();
        let mut query = connection
            .prepare(
                "SELECT s.command, s.zone, s.journal, s.sequence, s.statement, s.serial, s.actor,
                        s.at, c.state, s.bound
                 FROM freeze_statements s JOIN commands c ON c.id = s.command
                 WHERE s.zone = ?1
                 ORDER BY s.at, s.command",
            )
            .map_err(failed)?;
        let rows = query
            .query_map(params![zone], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                ))
            })
            .map_err(failed)?;
        rows.map(|row| {
            let (command, zone, journal, sequence, statement, serial, actor, at, state, bound) =
                row.map_err(failed)?;
            let unreadable =
                |problem: &str| StoreError::unreadable("freeze_statements", &command, problem);
            let journal = journal
                .map(|octets| <[u8; 16]>::try_from(octets.as_slice()))
                .transpose()
                .map_err(|_| unreadable("a journal id that is not 16 octets"))?;
            let sequence =
                u64::try_from(sequence).map_err(|_| unreadable("a negative sequence"))?;
            let stated = match (statement.as_str(), serial.map(u32::try_from)) {
                ("not-frozen", None) => Stated::NotFrozen,
                ("frozen-at", Some(Ok(serial))) => Stated::FrozenAt(Serial::new(serial)),
                _ => return Err(unreadable("a statement that this build does not know")),
            };
            let on = match bound.as_str() {
                "read" => StatedOn::Read,
                "gone" => StatedOn::Gone,
                _ => {
                    return Err(unreadable(
                        "a journal that this build does not know it read",
                    ));
                }
            };
            let state = CommandState::from_label(&state).ok_or_else(|| {
                unreadable("a state of its command that this build does not know")
            })?;
            let command = CommandId::new(command.clone())
                .ok_or_else(|| unreadable("an id that is no command id"))?;
            Ok(FreezeStatement {
                command,
                zone,
                journal,
                sequence,
                on,
                stated,
                actor,
                at: UnixSeconds::new(at),
                state,
            })
        })
        .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::control::JournalPlace;

    const J: [u8; 16] = [7; 16];

    fn fresh() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        (dir, store)
    }

    fn id(name: &str) -> CommandId {
        CommandId::new(name).unwrap()
    }

    fn stating<'a>(command: &'a CommandId, stated: Stated) -> FreezeStating<'a> {
        FreezeStating {
            command,
            zone: "home-arpa",
            journal: Some(J),
            sequence: 4,
            on: StatedOn::Read,
            stated,
            actor: "uid:1000",
            by: crate::control::tests::tester(),
            now: UnixSeconds::new(50),
        }
    }

    /// Rows of a table, by a query of one count.
    fn count(store: &ControlStore, sql: &str) -> i64 {
        store
            .lock_for_tests()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// A statement of a zone is held from its own table: one whose command row is gone, with the
    /// foreign keys off as a damaged ledger has it, still counts, where the list of statements,
    /// which joins the commands, has none. Control: a zone with no statement holds none. Break:
    /// the join with the commands, which hides the orphan.
    #[test]
    fn a_statement_whose_command_is_gone_is_still_held() {
        let (_dir, store) = fresh();
        assert!(!store.holds_freeze_statement("home-arpa").unwrap());
        let command = id("stated");
        store
            .activate_freeze_statement(&stating(&command, Stated::NotFrozen))
            .unwrap();
        assert!(store.holds_freeze_statement("home-arpa").unwrap());
        store
            .lock_for_tests()
            .execute_batch(
                "PRAGMA foreign_keys = OFF; DELETE FROM commands WHERE id = 'stated'; \
                 PRAGMA foreign_keys = ON;",
            )
            .unwrap();
        assert!(store.freeze_statements_of("home-arpa").unwrap().is_empty());
        assert!(store.holds_freeze_statement("home-arpa").unwrap());
        assert!(!store.holds_freeze_statement("other").unwrap());
    }

    /// A ledger of migration 20 opens at 21 with its commands, and takes a statement. The control:
    /// a fresh ledger takes one too. Break: migration 21 left out, and the write fails.
    #[test]
    fn a_ledger_of_migration_20_keeps_its_commands_and_takes_a_statement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::state_file::STATE_FILE);
        {
            let connection = super::super::open(
                &path,
                crate::open::Durability::Flush,
                &super::super::MIGRATIONS[..20],
            )
            .unwrap();
            connection
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, received_at)
                     VALUES ('old', 'api', 'ann', 'an old command', 'activated', 1)",
                    [],
                )
                .unwrap();
        }
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        assert!(store.get(&id("old")).unwrap().is_some());
        let command = id("stated");
        assert_eq!(
            store
                .activate_freeze_statement(&stating(&command, Stated::NotFrozen))
                .unwrap(),
            Outcome::Recorded(())
        );
        assert_eq!(store.freeze_statements_of("home-arpa").unwrap().len(), 1);
        let (_fresh_dir, fresh) = fresh();
        fresh
            .activate_freeze_statement(&stating(&command, Stated::NotFrozen))
            .unwrap();
        assert_eq!(fresh.freeze_statements_of("home-arpa").unwrap().len(), 1);
    }

    /// The table refuses a `frozen-at` with no serial, a `not-frozen` with one, a journal of 15
    /// octets, an empty actor, and a journal that is neither read nor gone. The control: each valid row writes. Break: the CHECK of the
    /// statement and its serial dropped.
    #[test]
    fn the_table_refuses_a_row_out_of_its_form() {
        let (_dir, store) = fresh();
        let connection = store.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES ('c', 'api', 's', 'activated', 1)",
                [],
            )
            .unwrap();
        let insert_on =
            |bound: &str, statement: &str, serial: Option<i64>, journal: Vec<u8>, actor: &str| {
                let result = connection.execute(
                    "INSERT INTO freeze_statements
                   (command, zone, journal, sequence, bound, statement, serial, actor, at)
                 VALUES ('c', 'z', ?1, 0, ?5, ?2, ?3, ?4, 1)",
                    params![journal, statement, serial, actor, bound],
                );
                if result.is_ok() {
                    connection
                        .execute("DELETE FROM freeze_statements", [])
                        .unwrap();
                }
                result.is_ok()
            };
        let insert = |statement: &str, serial: Option<i64>, journal: Vec<u8>, actor: &str| {
            insert_on("read", statement, serial, journal, actor)
        };
        assert!(!insert_on(
            "unread",
            "not-frozen",
            None,
            vec![0; 16],
            "uid:1"
        ));
        assert!(insert_on("gone", "not-frozen", None, vec![0; 16], "uid:1"));
        assert!(!insert("frozen-at", None, vec![0; 16], "uid:1"));
        assert!(!insert("not-frozen", Some(5), vec![0; 16], "uid:1"));
        assert!(!insert("not-frozen", None, vec![0; 15], "uid:1"));
        assert!(!insert("not-frozen", None, vec![0; 16], ""));
        assert!(!insert("frozen-at", Some(1 << 32), vec![0; 16], "uid:1"));
        assert!(insert("frozen-at", Some(5), vec![0; 16], "uid:1"));
        assert!(insert("not-frozen", None, vec![0; 16], "uid:1"));
    }

    /// A `frozen-at` that appends records its command at `received` with its zone and the
    /// statement together, and writes no highest sequence. An id that the ledger holds already
    /// writes no statement. A statement that the ledger refuses leaves no command row. The
    /// control: a new id writes both. Break: the statement in a transaction of its own.
    #[test]
    fn a_statement_that_appends_records_its_command_and_its_row_together() {
        let (_dir, store) = fresh();
        let command = id("frozen");
        assert_eq!(
            store
                .record_freeze_statement(&stating(&command, Stated::FrozenAt(Serial::new(9))))
                .unwrap(),
            Outcome::Recorded(())
        );
        let row = store.get(&command).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Received);
        assert_eq!(row.finished_at, None);
        assert_eq!(store.zones_of(&command).unwrap(), ["home-arpa"]);
        assert_eq!(store.highest_sequence(J).unwrap(), None);
        let held = store.freeze_statements_of("home-arpa").unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(
            (held[0].stated, held[0].state, held[0].sequence),
            (Stated::FrozenAt(Serial::new(9)), CommandState::Received, 4)
        );
        // The same id again writes nothing.
        let again = FreezeStating {
            zone: "other",
            ..stating(&command, Stated::NotFrozen)
        };
        assert!(matches!(
            store.record_freeze_statement(&again).unwrap(),
            Outcome::AlreadyRecorded(_)
        ));
        assert!(store.freeze_statements_of("other").unwrap().is_empty());
        // A sequence past i64 is refused before anything, and a journal row that the table
        // refuses rolls the command back.
        let past = id("past");
        let refused = FreezeStating {
            sequence: u64::MAX,
            ..stating(&past, Stated::NotFrozen)
        };
        assert!(store.record_freeze_statement(&refused).is_err());
        assert!(store.get(&past).unwrap().is_none());
        store
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE INSERT ON freeze_statements
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .unwrap();
        let rolled = id("rolled");
        assert!(
            store
                .record_freeze_statement(&stating(&rolled, Stated::NotFrozen))
                .is_err()
        );
        assert!(store.get(&rolled).unwrap().is_none());
        assert!(store.zones_of(&rolled).unwrap().is_empty());
    }

    /// A statement that writes no frame is `activated` with its time, with its statement, and with
    /// the highest sequence of its journal raised to its sequence, never lowered; it writes no
    /// place. The control: a gone journal of no record raises nothing. Break: no highest.
    #[test]
    fn a_statement_with_no_frame_activates_and_raises_the_highest_sequence() {
        let (_dir, store) = fresh();
        let command = id("not-frozen");
        store
            .activate_freeze_statement(&stating(&command, Stated::NotFrozen))
            .unwrap();
        let row = store.get(&command).unwrap().unwrap();
        assert_eq!(
            (row.state, row.finished_at),
            (CommandState::Activated, Some(UnixSeconds::new(50)))
        );
        assert_eq!(
            row.summary,
            "zone journal settle-freeze home-arpa not-frozen"
        );
        assert_eq!(store.highest_sequence(J).unwrap(), Some(4));
        assert!(store.places_of(&command).unwrap().is_empty());
        // A higher sequence stays.
        store
            .record_highest(JournalPlace {
                journal: J,
                sequence: 9,
            })
            .unwrap();
        let lower = id("lower");
        store
            .activate_freeze_statement(&stating(&lower, Stated::FrozenAt(Serial::new(3))))
            .unwrap();
        assert_eq!(store.highest_sequence(J).unwrap(), Some(9));
        // A gone journal of which the ledger records none raises nothing.
        let gone = id("gone");
        let none = FreezeStating {
            journal: None,
            on: StatedOn::Gone,
            zone: "gone-test",
            ..stating(&gone, Stated::NotFrozen)
        };
        store.activate_freeze_statement(&none).unwrap();
        assert_eq!(count(&store, "SELECT count(*) FROM journal_highest"), 1);
        let held = store.freeze_statements_of("gone-test").unwrap();
        assert_eq!(
            (held[0].journal, held[0].on, held[0].actor.as_str()),
            (None, StatedOn::Gone, "uid:1000")
        );
    }

    /// The statements of a zone are its own, each with the state of its command. The control: a
    /// statement of another zone. Break: the query without its zone.
    #[test]
    fn the_statements_of_a_zone_are_its_own() {
        let (_dir, store) = fresh();
        let (one, two) = (id("one"), id("two"));
        store
            .activate_freeze_statement(&stating(&one, Stated::NotFrozen))
            .unwrap();
        store
            .record_freeze_statement(&FreezeStating {
                zone: "lab-test",
                ..stating(&two, Stated::FrozenAt(Serial::new(1)))
            })
            .unwrap();
        let home = store.freeze_statements_of("home-arpa").unwrap();
        assert_eq!(home.len(), 1);
        assert_eq!(
            (home[0].command.as_str(), home[0].state),
            ("one", CommandState::Activated)
        );
        let lab = store.freeze_statements_of("lab-test").unwrap();
        assert_eq!(
            (lab[0].command.as_str(), lab[0].state),
            ("two", CommandState::Received)
        );
    }

    /// A build of migration 20 refuses the ledger after migration 21. The control: it opens a
    /// ledger of migration 20.
    #[test]
    fn a_build_of_migration_20_refuses_the_ledger_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::state_file::STATE_FILE);
        let older = &super::super::MIGRATIONS[..20];
        drop(super::super::open(&path, crate::open::Durability::Flush, older).unwrap());
        drop(super::super::open(&path, crate::open::Durability::Flush, older).unwrap());
        drop(crate::state_file::testing::control(dir.path()).unwrap());
        assert!(matches!(
            super::super::open(&path, crate::open::Durability::Flush, older),
            Err(StoreError::PartFromTheFuture { .. })
        ));
    }
}
