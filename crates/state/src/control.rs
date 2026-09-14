//! `control.sqlite`: revisions, the command log, and the audit trail.
//!
//! One writer, which is the command applier. SQLite permits one writer anyway;
//! naming it means the serialization happens in code that can be reasoned about
//! rather than turning up as a busy error under load.
//!
//! This store records what happened and answers questions about it. It does not
//! know what a configuration file is: a command arrives as an identifier, an
//! origin and a summary, and the crate that owns the file format keeps the
//! meaning.
//!
//! See `docs/03-config-store-and-api/08-state-stores.md`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ariadne_core::{ChangeOrigin, CommandId, CommandState};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StoreError;
use crate::open::{Durability, Migration, open};

/// The file name inside the state root.
pub const FILE: &str = "control.sqlite";

/// The longest text this store keeps in a summary or a reason.
///
/// These arrive from a submitter, so they are bounded rather than trusted.
/// Longer text is cut, because losing the end of an explanation is better than
/// refusing to record that a change happened. Found by review.
pub const MAX_TEXT: usize = 4096;

/// The largest staged generation this store will hold.
///
/// A manifest of a few files is a few hundred bytes. This is room for a
/// thousand zones and a refusal past that, so a bug upstream cannot fill the
/// database through this column.
pub const MAX_GENERATION_BYTES: usize = 1 << 20;

/// The most rows one audit query returns.
///
/// A caller asking for more gets this. A `usize` that reached SQLite as a
/// negative number meant no limit at all, which read the whole history while
/// holding the writer's lock. Found by review.
pub const MAX_AUDIT_ROWS: usize = 10_000;

/// Cut text to a length, on a character boundary.
fn truncated(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Every migration, in order. Append only; never edit one that has shipped.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    statements: "
        CREATE TABLE commands (
            id            TEXT    PRIMARY KEY,
            revision      INTEGER NOT NULL UNIQUE,
            origin        TEXT    NOT NULL,
            actor         TEXT,
            summary       TEXT    NOT NULL,
            state         TEXT    NOT NULL,
            problem       TEXT,
            generation    BLOB,
            received_at   INTEGER NOT NULL,
            finished_at   INTEGER
        );
        CREATE INDEX commands_by_time ON commands (received_at);
        CREATE INDEX commands_by_state ON commands (state);
    ",
}];

/// One command as it was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub id: CommandId,
    /// Allocated when the command was recorded, in the same transaction, so a
    /// number is never handed out for a change that was not written down.
    pub revision: u64,
    pub origin: ChangeOrigin,
    /// What the command asked for, in words, for somebody reading the log.
    pub summary: String,
    pub state: CommandState,
    /// Why it failed, when it did.
    pub problem: Option<String>,
    /// What was staged, as the applier wrote it down.
    ///
    /// Opaque here. A restart has to activate a command left at `staged`, and
    /// activating a generation needs its manifest, its parent and its
    /// deletions. Recomputing them from the directory would prove the directory
    /// matches itself and nothing about what was meant to be there. So the
    /// applier stores what it staged and this keeps the bytes, which is how the
    /// store records it without knowing what a configuration file is.
    /// Found by review.
    pub generation: Option<Vec<u8>>,
    /// Seconds since the Unix epoch.
    pub received_at: i64,
    pub finished_at: Option<i64>,
}

/// Revisions, commands, and the audit trail.
pub struct ControlStore {
    /// A `Mutex` rather than a pool. There is one writer by design, the
    /// operations are short, and a pool would add a way for two connections to
    /// hold two transactions against a database that permits one writer.
    connection: Mutex<Connection>,
    path: PathBuf,
}

impl ControlStore {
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

    /// The connection, for a test that has to write a row this API cannot.
    ///
    /// Recovery has to cope with rows an earlier version or an interrupted run
    /// left behind, and the only way to test that is to write one.
    #[doc(hidden)]
    pub fn lock_for_tests(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.lock()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned lock means a thread panicked holding it. The database is
        // not damaged by that, and refusing every later write would turn one
        // panic into a server that cannot record anything.
        self.connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a command and allocate its revision, in one transaction.
    ///
    /// These two commit together, and this is the only place in the write path
    /// where the word belongs: staging a directory and moving a pointer are
    /// other durability domains and cannot join them.
    ///
    /// A repeated identifier returns what was recorded the first time, without
    /// writing anything. That is what makes a retry after a timeout safe.
    pub fn record(
        &self,
        id: &CommandId,
        origin: &ChangeOrigin,
        summary: &str,
        now: i64,
    ) -> Result<Outcome, StoreError> {
        let mut connection = self.lock();
        // `BEGIN IMMEDIATE`, because this reads the highest revision and then writes a
        // row against it. A deferred transaction takes the write lock at the insert, and
        // SQLite refuses that at once when another connection committed since the read.
        // The wait a busy timeout buys does not apply to that refusal, so a backup
        // opening the databases beside this made a change fail with `database is locked`.
        // Taking the write lock first is the same rule the account writes follow
        // (ADR-026). Found by a test that ran a change and a backup together.
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;

        if let Some(existing) = read_one(&transaction, id)? {
            return Ok(Outcome::AlreadyRecorded(existing));
        }

        // The next number, from the table itself rather than a counter that
        // could disagree with it. A number is skipped when a command is
        // discarded, which costs nothing: revisions are identifiers, not a
        // count of anything.
        let highest: Option<i64> = transaction
            .query_row("SELECT MAX(revision) FROM commands", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("reading the highest revision", &error))?;
        let revision = highest.unwrap_or(0) + 1;

        transaction
            .execute(
                "INSERT INTO commands
                   (id, revision, origin, actor, summary, state, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    id.as_str(),
                    revision,
                    origin.label(),
                    origin.actor().map(|actor| truncated(actor, MAX_TEXT)),
                    truncated(summary, MAX_TEXT),
                    CommandState::Received.label(),
                    now,
                ],
            )
            .map_err(|error| StoreError::failed("recording a command", &error))?;

        transaction
            .commit()
            .map_err(|error| StoreError::failed("committing a command", &error))?;

        #[allow(clippy::cast_sign_loss)]
        Ok(Outcome::Recorded(revision as u64))
    }

    /// Mark a command staged, with what was staged.
    ///
    /// The bytes are whatever the applier needs to activate this afterwards,
    /// and they are written in the same statement as the state. A restart that
    /// found `staged` without them could not finish the command, which is the
    /// one thing that state promises.
    pub fn stage(&self, id: &CommandId, generation: &[u8]) -> Result<(), StoreError> {
        if generation.len() > MAX_GENERATION_BYTES {
            return Err(StoreError::Failed {
                operation: "staging a command",
                problem: format!(
                    "what was staged is {} bytes, over the {MAX_GENERATION_BYTES} allowed",
                    generation.len()
                ),
            });
        }
        self.update(
            id,
            "UPDATE commands SET state = ?2, generation = ?3 WHERE id = ?1",
            params![id.as_str(), CommandState::Staged.label(), generation],
        )
    }

    /// Move a command to a state that is not `staged`.
    ///
    /// `problem` belongs with [`CommandState::Failed`] and is what the audit
    /// row shows. A refusal is written down like a success, because a log that
    /// holds only what worked cannot answer "why did my change not happen".
    ///
    /// `staged` goes through [`ControlStore::stage`], which also records what
    /// was staged. One state, one way to write it.
    pub fn set_state(
        &self,
        id: &CommandId,
        state: CommandState,
        problem: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        if state == CommandState::Staged {
            return Err(StoreError::Failed {
                operation: "setting a command's state",
                problem: "staged is written by `stage`, which also records what was staged"
                    .to_string(),
            });
        }
        let problem = problem.map(|text| truncated(text, MAX_TEXT));
        let finished = (!state.needs_recovery()).then_some(now);
        self.update(
            id,
            "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4 WHERE id = ?1",
            params![id.as_str(), state.label(), problem, finished],
        )
    }

    /// Run an update that must match exactly one command.
    fn update(
        &self,
        id: &CommandId,
        sql: &str,
        parameters: impl rusqlite::Params,
    ) -> Result<(), StoreError> {
        let changed = self
            .lock()
            .execute(sql, parameters)
            .map_err(|error| StoreError::failed("updating a command", &error))?;
        if changed == 0 {
            return Err(StoreError::unreadable(
                "commands",
                id.as_str(),
                "no such command, so its state cannot be moved",
            ));
        }
        Ok(())
    }

    /// One command, or `None` when this identifier has not been seen.
    pub fn get(&self, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
        read_one(&self.lock(), id)
    }

    /// The command that was given this revision, or `None` for a revision no
    /// command claims.
    ///
    /// A query rather than a walk of the audit trail. The caller wants one row
    /// out of a table that only grows, and reading a page of the newest rows
    /// and looking through it stops finding the answer as soon as the log is
    /// longer than the page. Found by review.
    pub fn by_revision(&self, revision: u64) -> Result<Option<Recorded>, StoreError> {
        let Ok(revision) = i64::try_from(revision) else {
            return Ok(None);
        };
        self.lock()
            .query_row(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at
                 FROM commands WHERE revision = ?1",
                params![revision],
                row_to_recorded,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a command by revision", &error))?
            .transpose()
    }

    /// Every command a restart still has something to do about, oldest first.
    ///
    /// `received` is discarded and `staged` is finished. Both are read at
    /// startup, before anything else writes.
    ///
    /// The query asks for everything that is **not** finished rather than for
    /// the two states this build knows are unfinished. A row written by a newer
    /// build carries a state this one cannot read, and naming the wanted states
    /// would skip it silently and walk past work left half done. Written this
    /// way it reaches the decoder, which refuses it. Found by review.
    pub fn unfinished(&self) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at
                 FROM commands WHERE state NOT IN (?1, ?2) ORDER BY revision",
            )
            .map_err(|error| StoreError::failed("preparing the unfinished query", &error))?;

        let rows = statement
            .query_map(
                params![
                    CommandState::Activated.label(),
                    CommandState::Failed.label()
                ],
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading unfinished commands", &error))?;

        collect(rows)
    }

    /// The newest command that was refused, or `None` when none was.
    ///
    /// One row rather than a page of them, because `/health` asks this on every
    /// check (`09-http-api.md`). Reading the audit page to find it would read two
    /// hundred rows to use one.
    pub fn last_failure(&self) -> Result<Option<Recorded>, StoreError> {
        let connection = self.lock();
        connection
            .query_row(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at
                 FROM commands WHERE state = ?1
                 ORDER BY received_at DESC, revision DESC LIMIT 1",
                params![CommandState::Failed.label()],
                row_to_recorded,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading the last failure", &error))?
            .transpose()
    }

    /// The audit trail: every command, newest first, with its origin, its time,
    /// its outcome and its revision.
    pub fn audit(&self, since: i64, limit: usize) -> Result<Vec<Recorded>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(
                "SELECT id, revision, origin, actor, summary, state, problem, generation,
                        received_at, finished_at
                 FROM commands WHERE received_at >= ?1
                 ORDER BY received_at DESC, revision DESC LIMIT ?2",
            )
            .map_err(|error| StoreError::failed("preparing the audit query", &error))?;

        let rows = statement
            .query_map(
                params![since, limit.min(MAX_AUDIT_ROWS) as i64],
                row_to_recorded,
            )
            .map_err(|error| StoreError::failed("reading the audit trail", &error))?;

        collect(rows)
    }
}

/// What `record` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Written down, with this revision allocated.
    Recorded(u64),
    /// This identifier was already used. Nothing was written, and here is what
    /// happened the first time.
    AlreadyRecorded(Recorded),
}

fn read_one(connection: &Connection, id: &CommandId) -> Result<Option<Recorded>, StoreError> {
    connection
        .query_row(
            "SELECT id, revision, origin, actor, summary, state, problem, generation,
                    received_at, finished_at
             FROM commands WHERE id = ?1",
            params![id.as_str()],
            row_to_recorded,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a command", &error))?
        .transpose()
}

/// One row, or the reason it cannot be read.
///
/// The inner `Result` is not noise. A row holding a state or an origin this
/// binary does not know is a row written by another version, and guessing at it
/// is how an audit trail starts lying.
type RowResult = Result<Recorded, StoreError>;

fn row_to_recorded(row: &rusqlite::Row<'_>) -> rusqlite::Result<RowResult> {
    let id: String = row.get(0)?;
    let revision: i64 = row.get(1)?;
    let origin: String = row.get(2)?;
    let actor: Option<String> = row.get(3)?;
    let summary: String = row.get(4)?;
    let state: String = row.get(5)?;
    let problem: Option<String> = row.get(6)?;
    let generation: Option<Vec<u8>> = row.get(7)?;
    let received_at: i64 = row.get(8)?;
    let finished_at: Option<i64> = row.get(9)?;

    Ok(build(
        id,
        revision,
        &origin,
        actor.as_deref(),
        summary,
        &state,
        problem,
        generation,
        received_at,
        finished_at,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build(
    id: String,
    revision: i64,
    origin: &str,
    actor: Option<&str>,
    summary: String,
    state: &str,
    problem: Option<String>,
    generation: Option<Vec<u8>>,
    received_at: i64,
    finished_at: Option<i64>,
) -> RowResult {
    let Some(command_id) = CommandId::new(id.clone()) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            "an empty identifier",
        ));
    };
    let Some(origin) = ChangeOrigin::from_parts(origin, actor) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            format!("an origin this build does not know: {origin:?}"),
        ));
    };
    let Some(state) = CommandState::from_label(state) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            format!("a state this build does not know: {state:?}"),
        ));
    };
    let Ok(revision) = u64::try_from(revision) else {
        return Err(StoreError::unreadable(
            "commands",
            id,
            format!("a revision that is not a number of one: {revision}"),
        ));
    };

    Ok(Recorded {
        id: command_id,
        revision,
        origin,
        summary,
        state,
        problem,
        generation,
        received_at,
        finished_at,
    })
}

fn collect<I>(rows: I) -> Result<Vec<Recorded>, StoreError>
where
    I: Iterator<Item = rusqlite::Result<RowResult>>,
{
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|error| StoreError::failed("reading a row", &error))??);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        (dir, store)
    }

    fn id(text: &str) -> CommandId {
        CommandId::new(text).expect("a test identifier is not empty")
    }

    fn api() -> ChangeOrigin {
        ChangeOrigin::Api {
            user: "dfisenko".into(),
        }
    }

    fn revision(outcome: Outcome) -> u64 {
        match outcome {
            Outcome::Recorded(revision) => revision,
            Outcome::AlreadyRecorded(recorded) => {
                panic!("expected a new record, got revision {}", recorded.revision)
            }
        }
    }

    #[test]
    fn a_fresh_database_has_no_commands() {
        let (_dir, store) = store();
        assert!(store.audit(0, 100).unwrap().is_empty());
        assert!(store.unfinished().unwrap().is_empty());
        assert!(store.get(&id("nothing")).unwrap().is_none());
    }

    /// Revisions go up, one per command, and start at one so that zero can mean
    /// "no revision yet" everywhere else.
    #[test]
    fn every_command_gets_the_next_revision() {
        let (_dir, store) = store();
        for expected in 1..=5 {
            let outcome = store
                .record(&id(&format!("c{expected}")), &api(), "set a thing", 100)
                .unwrap();
            assert_eq!(revision(outcome), expected);
        }
    }

    /// The identifier is what makes a retry safe. A repeated one writes nothing
    /// and answers with what happened the first time.
    #[test]
    fn a_repeated_identifier_records_once_and_answers_the_same() {
        let (_dir, store) = store();
        let first = revision(store.record(&id("c1"), &api(), "set a thing", 100).unwrap());
        store
            .set_state(&id("c1"), CommandState::Activated, None, 101)
            .unwrap();

        let again = store.record(&id("c1"), &api(), "set a thing", 200).unwrap();
        match again {
            Outcome::AlreadyRecorded(recorded) => {
                assert_eq!(recorded.revision, first);
                assert_eq!(recorded.state, CommandState::Activated);
                assert_eq!(recorded.received_at, 100, "the retry rewrote the time");
            }
            Outcome::Recorded(revision) => panic!("it applied twice, as revision {revision}"),
        }

        // And no second revision was allocated.
        let next = revision(store.record(&id("c2"), &api(), "another", 300).unwrap());
        assert_eq!(next, first + 1);
    }

    /// A command walks through its states, and the finishing time is written
    /// only when it finishes.
    #[test]
    fn a_command_records_where_it_got_to() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "set a thing", 100).unwrap();

        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Received);
        assert_eq!(recorded.finished_at, None);

        store.stage(&id("c1"), b"what was staged").unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Staged);
        assert_eq!(
            recorded.finished_at, None,
            "staged is not finished, so it must not be stamped"
        );

        store
            .set_state(&id("c1"), CommandState::Activated, None, 102)
            .unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Activated);
        assert_eq!(recorded.finished_at, Some(102));
    }

    /// A refusal is written down like a success. A log holding only what worked
    /// cannot answer "why did my change not happen".
    #[test]
    fn a_refusal_is_in_the_log_with_its_reason() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "set a thing", 100).unwrap();
        store
            .set_state(
                &id("c1"),
                CommandState::Failed,
                Some("cache_bytes is below 32768"),
                101,
            )
            .unwrap();

        let rows = store.audit(0, 100).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, CommandState::Failed);
        assert_eq!(
            rows[0].problem.as_deref(),
            Some("cache_bytes is below 32768")
        );
        assert_eq!(rows[0].finished_at, Some(101));
    }

    /// A restart reads what is unfinished. `activated` and `failed` are done
    /// and must not turn up.
    #[test]
    fn only_the_unfinished_commands_come_back_for_recovery() {
        let (_dir, store) = store();
        for (name, state) in [
            ("received", None),
            ("staged", Some(CommandState::Staged)),
            ("activated", Some(CommandState::Activated)),
            ("failed", Some(CommandState::Failed)),
        ] {
            store.record(&id(name), &api(), name, 100).unwrap();
            if let Some(state) = state {
                match state {
                    CommandState::Staged => store.stage(&id(name), b"staged").unwrap(),
                    other => store.set_state(&id(name), other, None, 101).unwrap(),
                }
            }
        }

        let unfinished: Vec<String> = store
            .unfinished()
            .unwrap()
            .into_iter()
            .map(|recorded| recorded.id.to_string())
            .collect();
        assert_eq!(unfinished, vec!["received", "staged"]);
    }

    /// A hand edit and an API edit are the same shape, differing in origin.
    #[test]
    fn a_hand_edit_and_an_api_edit_differ_only_in_origin() {
        let (_dir, store) = store();
        store
            .record(
                &id("by-hand"),
                &ChangeOrigin::Filesystem,
                "server.toml",
                100,
            )
            .unwrap();
        store
            .record(&id("by-api"), &api(), "server.toml", 100)
            .unwrap();
        for name in ["by-hand", "by-api"] {
            store
                .set_state(&id(name), CommandState::Activated, None, 101)
                .unwrap();
        }

        let hand = store.get(&id("by-hand")).unwrap().unwrap();
        let api_row = store.get(&id("by-api")).unwrap().unwrap();

        assert_eq!(hand.origin, ChangeOrigin::Filesystem);
        assert_eq!(
            api_row.origin,
            ChangeOrigin::Api {
                user: "dfisenko".into()
            }
        );
        assert_eq!(hand.summary, api_row.summary);
        assert_eq!(hand.state, api_row.state);
    }

    /// The audit trail is newest first and bounded, so a caller cannot ask for
    /// the whole history by accident.
    #[test]
    fn the_audit_trail_is_newest_first_and_bounded() {
        let (_dir, store) = store();
        for n in 1..=10 {
            store
                .record(&id(&format!("c{n}")), &api(), "a change", 100 + n)
                .unwrap();
        }

        let rows = store.audit(0, 3).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].received_at, 110);
        assert_eq!(rows[2].received_at, 108);

        // And `since` is a floor on the time.
        let recent = store.audit(108, 100).unwrap();
        assert_eq!(recent.len(), 3);
    }

    /// A row written by a version that knew more is a refusal, not a guess. An
    /// audit trail that quietly reads an unknown origin as something else is
    /// worse than one that stops.
    #[test]
    fn a_row_this_build_cannot_read_is_an_error_rather_than_a_guess() {
        let (dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        // What a newer build might have written.
        store
            .lock()
            .execute(
                "UPDATE commands SET origin = 'from-the-future' WHERE id = 'c1'",
                [],
            )
            .unwrap();

        let error = store.get(&id("c1")).expect_err("an unknown origin");
        assert!(error.to_string().contains("from-the-future"), "{error}");
        assert!(store.audit(0, 100).is_err());
        let _ = dir;
    }

    /// A row a newer build wrote is not walked past. Naming the states this
    /// build calls unfinished would skip it silently and leave half-done work
    /// on the disk; asking for everything that is not finished sends it to the
    /// decoder, which refuses it.
    #[test]
    fn a_state_this_build_does_not_know_is_not_treated_as_finished() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();
        store
            .lock()
            .execute(
                "UPDATE commands SET state = 'half-activated' WHERE id = 'c1'",
                [],
            )
            .unwrap();

        let error = store
            .unfinished()
            .expect_err("a state this build cannot read");
        assert!(error.to_string().contains("half-activated"), "{error}");
    }

    /// An audit limit is bounded. A `usize` reaching SQLite as a negative
    /// number meant no limit at all, which read the whole history while holding
    /// the writer's lock.
    #[test]
    fn the_audit_limit_cannot_become_no_limit() {
        let (_dir, store) = store();
        for n in 1..=20 {
            store
                .record(&id(&format!("c{n}")), &api(), "a change", 100)
                .unwrap();
        }

        assert!(store.audit(0, 0).unwrap().is_empty(), "zero is zero rows");
        assert_eq!(store.audit(0, 5).unwrap().len(), 5);
        // The value that used to arrive as -1, meaning everything.
        assert_eq!(store.audit(0, usize::MAX).unwrap().len(), 20);
    }

    /// Text a submitter chose is bounded rather than trusted.
    #[test]
    fn a_summary_and_a_reason_are_cut_rather_than_stored_whole() {
        let (_dir, store) = store();
        let huge = "x".repeat(MAX_TEXT * 3);
        store.record(&id("c1"), &api(), &huge, 100).unwrap();
        store
            .set_state(&id("c1"), CommandState::Failed, Some(&huge), 101)
            .unwrap();

        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.summary.len(), MAX_TEXT);
        assert_eq!(recorded.problem.unwrap().len(), MAX_TEXT);
    }

    /// Cutting happens on a character boundary, so a long name in another
    /// script does not become invalid text.
    #[test]
    fn cutting_text_does_not_split_a_character() {
        let text = "\u{4e2d}".repeat(MAX_TEXT);
        let cut = truncated(&text, MAX_TEXT);
        assert!(cut.len() <= MAX_TEXT);
        assert!(text.starts_with(&cut), "it cut somewhere else");
    }

    /// What was staged is bounded too, so a bug upstream cannot fill the
    /// database through one column.
    #[test]
    fn what_was_staged_is_bounded() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        let huge = vec![0u8; MAX_GENERATION_BYTES + 1];
        let error = store.stage(&id("c1"), &huge).expect_err("too large");
        assert!(error.to_string().contains("over the"), "{error}");

        // And the command did not move.
        assert_eq!(
            store.get(&id("c1")).unwrap().unwrap().state,
            CommandState::Received
        );
    }

    /// Two threads recording at once get two revisions, not one twice.
    ///
    /// One store, so one mutex and one connection. The number comes from the
    /// table inside the same transaction as the insert, and the lock is what
    /// makes the read and the write one step.
    #[test]
    fn two_threads_recording_at_once_get_different_revisions() {
        let (_dir, store) = store();
        let writers = 16;

        std::thread::scope(|scope| {
            for n in 0..writers {
                let store = &store;
                scope.spawn(move || {
                    store
                        .record(&id(&format!("c{n}")), &api(), "a change", 100)
                        .expect("recording failed under contention");
                });
            }
        });

        let mut revisions: Vec<u64> = store
            .audit(0, 100)
            .unwrap()
            .into_iter()
            .map(|recorded| recorded.revision)
            .collect();
        revisions.sort_unstable();
        assert_eq!(
            revisions,
            (1..=writers as u64).collect::<Vec<_>>(),
            "two commands shared a revision, or one was skipped"
        );
    }

    /// A panic while a command is being recorded does not stop the next one.
    ///
    /// The lock is taken back rather than propagated: the database is not
    /// damaged by a panic elsewhere, and refusing every later write would turn
    /// one panic into a server that cannot record anything. The half-finished
    /// transaction is rolled back as its guard unwinds.
    #[test]
    fn a_panic_while_recording_does_not_poison_the_store() {
        let (_dir, store) = store();
        store.record(&id("c1"), &api(), "a change", 100).unwrap();

        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = store.lock();
                    panic!("something went wrong holding the lock");
                })
                .join()
        });
        assert!(panicked.is_err(), "the thread did not panic");

        // The store still works, and the revision counter is where it was.
        let outcome = store.record(&id("c2"), &api(), "another", 200).unwrap();
        assert_eq!(revision(outcome), 2);
        assert_eq!(store.audit(0, 100).unwrap().len(), 2);
    }

    /// Moving a command that is not there is an error rather than a silent
    /// nothing, because the caller believed it had recorded one.
    #[test]
    fn setting_the_state_of_a_command_that_is_not_there_is_an_error() {
        let (_dir, store) = store();
        let error = store
            .set_state(&id("never-recorded"), CommandState::Activated, None, 100)
            .expect_err("there is no such command");
        assert!(error.to_string().contains("no such command"), "{error}");
    }

    /// The database survives being closed and opened, which is the whole point
    /// of it, and the revision counter carries on from where it was.
    #[test]
    fn everything_is_still_there_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = ControlStore::open(dir.path()).unwrap();
            store.record(&id("c1"), &api(), "a change", 100).unwrap();
            store.stage(&id("c1"), b"what was staged").unwrap();
        }

        let store = ControlStore::open(dir.path()).unwrap();
        let recorded = store.get(&id("c1")).unwrap().unwrap();
        assert_eq!(recorded.state, CommandState::Staged);
        assert_eq!(recorded.revision, 1);
        assert_eq!(
            recorded.generation.as_deref(),
            Some(b"what was staged".as_slice()),
            "a restart cannot finish a staged command without what was staged"
        );

        let next = revision(store.record(&id("c2"), &api(), "another", 200).unwrap());
        assert_eq!(next, 2, "the revision counter restarted");
    }

    /// Opening twice is opening the same database, not two.
    #[test]
    fn migrations_run_once_however_often_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..3 {
            ControlStore::open(dir.path()).unwrap();
        }
        let store = ControlStore::open(dir.path()).unwrap();
        let versions: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM schema_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(versions, 1, "a migration ran again");
    }
}
