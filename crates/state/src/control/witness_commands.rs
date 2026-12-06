//! The audit rows of the commands of the serial witness, and the mark `witness_since`, in
//! `control.sqlite`.
//!
//! A table of their own, and no rows of `commands`. A row of `commands` at `received` is one that
//! the recovery of a start discards, and an audit row at `received` settles by the id that
//! the part `serials` holds ([`crate::witness::settle_of`]). Each row holds what the settle needs:
//! the lineage of the witness that the command writes to, its mark of a lost history, and the
//! intent whole, one row of `witness_command_rows` per apex. Its fingerprint is the fingerprint
//! that `applied` holds, so the read checks the two together.

use dns_proto::Serial;
use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::ControlStore;
use crate::error::StoreError;
use crate::witness::{
    AuditState, IntendedQuarantine, IntendedRow, IntentVersion, MAX_WITNESS_ROWS, OldSerials,
    QuarantineContent, WitnessAudit, WitnessCommandKind, WitnessContent, WitnessFile,
    WitnessIntent, WitnessState,
};

/// Migration 17 of `control.sqlite`.
pub(super) const MIGRATION_17: &str = "
    -- One row per audited command of the serial witness: `accept`, `raise` or `reset`.
    -- `settled_at` is set exactly when the row is no longer 'received'. `intent_version` names
    -- the canonical form of the rows of the intent, and of their fingerprint.
    CREATE TABLE witness_commands (
        command        BLOB    PRIMARY KEY CHECK (length(command) = 16),
        kind           TEXT    NOT NULL CHECK (kind IN ('accept', 'raise', 'reset')),
        actor          TEXT    NOT NULL,
        lineage        BLOB    NOT NULL CHECK (length(lineage) = 16),
        history_lost   INTEGER,
        intent_version INTEGER NOT NULL CHECK (intent_version = 1),
        fingerprint    BLOB    NOT NULL CHECK (length(fingerprint) = 32),
        summary        TEXT    NOT NULL,
        state          TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        received_at    INTEGER NOT NULL,
        settled_at     INTEGER,
        CHECK ((state = 'received') = (settled_at IS NULL))
    ) STRICT;
    CREATE INDEX witness_commands_received ON witness_commands (state, received_at);

    -- The intent of a command whole: one row per apex, in the order of its writes, with what the
    -- row of the witness says before and after. A side that is NULL in F is no row.
    CREATE TABLE witness_command_rows (
        command     BLOB    NOT NULL REFERENCES witness_commands (command) ON DELETE CASCADE,
        position    INTEGER NOT NULL CHECK (position >= 0),
        apex        BLOB    NOT NULL CHECK (length(apex) BETWEEN 1 AND 255),
        old_first   INTEGER CHECK (old_first BETWEEN 0 AND 4294967295),
        old_serial  INTEGER CHECK (old_serial BETWEEN 0 AND 4294967295),
        old_digest  BLOB    CHECK (old_digest IS NULL OR length(old_digest) = 32),
        old_version INTEGER CHECK (old_version BETWEEN 0 AND 65535),
        old_state   TEXT    CHECK (old_state IN ('served', 'fenced')),
        new_first   INTEGER CHECK (new_first BETWEEN 0 AND 4294967295),
        new_serial  INTEGER CHECK (new_serial BETWEEN 0 AND 4294967295),
        new_digest  BLOB    CHECK (new_digest IS NULL OR length(new_digest) = 32),
        new_version INTEGER CHECK (new_version BETWEEN 0 AND 65535),
        new_state   TEXT    CHECK (new_state IN ('served', 'fenced')),
        CHECK ((old_first IS NULL) = (old_serial IS NULL)
           AND (old_first IS NULL) = (old_version IS NULL)
           AND (old_first IS NULL) = (old_state IS NULL)
           AND (old_first IS NOT NULL OR old_digest IS NULL)),
        CHECK ((new_first IS NULL) = (new_serial IS NULL)
           AND (new_first IS NULL) = (new_version IS NULL)
           AND (new_first IS NULL) = (new_state IS NULL)
           AND (new_first IS NOT NULL OR new_digest IS NULL)),
        PRIMARY KEY (command, position)
    ) STRICT;

    -- The mark that the serial witness exists: the time of the first start that made it. A mark
    -- with no file of the witness is a lost witness.
    CREATE TABLE witness_since (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        at  INTEGER NOT NULL
    ) STRICT;
";

/// Migration 20 of `control.sqlite`: an intent of version 2 holds, for each apex, the EXPIRE that
/// the command states and the quarantine row that it writes, before and after. The table
/// of the commands is made again, because its check of `intent_version` takes 1 alone, with its
/// index of the rows at `received`. The migration runs with foreign keys off, so the rows of
/// `witness_command_rows` stay, and their key names the table again after the rename. A row of
/// version 1 holds NULL in the new columns.
pub(super) const MIGRATION_20: &str = "
    CREATE TABLE witness_commands_next (
        command        BLOB    PRIMARY KEY CHECK (length(command) = 16),
        kind           TEXT    NOT NULL CHECK (kind IN ('accept', 'raise', 'reset')),
        actor          TEXT    NOT NULL,
        lineage        BLOB    NOT NULL CHECK (length(lineage) = 16),
        history_lost   INTEGER,
        intent_version INTEGER NOT NULL CHECK (intent_version IN (1, 2)),
        fingerprint    BLOB    NOT NULL CHECK (length(fingerprint) = 32),
        summary        TEXT    NOT NULL,
        state          TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        received_at    INTEGER NOT NULL,
        settled_at     INTEGER,
        CHECK ((state = 'received') = (settled_at IS NULL))
    ) STRICT;
    INSERT INTO witness_commands_next
        SELECT command, kind, actor, lineage, history_lost, intent_version, fingerprint, summary,
               state, received_at, settled_at
        FROM witness_commands;
    DROP TABLE witness_commands;
    ALTER TABLE witness_commands_next RENAME TO witness_commands;
    CREATE INDEX witness_commands_received ON witness_commands (state, received_at);

    -- The stated EXPIRE, and the quarantine row before (q_old_*) and after (q_new_*). A row of
    -- version 1, and an apex whose row did not change, hold NULL in q_new_until.
    ALTER TABLE witness_command_rows ADD COLUMN stated_expire INTEGER
        CHECK (stated_expire IS NULL OR stated_expire BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_old_until INTEGER;
    ALTER TABLE witness_command_rows ADD COLUMN q_old_expire INTEGER
        CHECK (q_old_expire IS NULL OR q_old_expire BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_new_until INTEGER;
    ALTER TABLE witness_command_rows ADD COLUMN q_new_expire INTEGER
        CHECK (q_new_expire IS NULL OR q_new_expire BETWEEN 0 AND 4294967295);
";

/// Migration 22 of `control.sqlite`: an intent of version 3 holds the arc of old serials of the
/// quarantine row before and after, and the arc that the command states. The table of
/// the commands is made again for its check of `intent_version`, as migration 20 made it, with
/// foreign keys off, so the rows of `witness_command_rows` stay. A row of version 1 or 2 holds
/// NULL in the new columns.
pub(super) const MIGRATION_22: &str = "
    CREATE TABLE witness_commands_next (
        command        BLOB    PRIMARY KEY CHECK (length(command) = 16),
        kind           TEXT    NOT NULL CHECK (kind IN ('accept', 'raise', 'reset')),
        actor          TEXT    NOT NULL,
        lineage        BLOB    NOT NULL CHECK (length(lineage) = 16),
        history_lost   INTEGER,
        intent_version INTEGER NOT NULL CHECK (intent_version IN (1, 2, 3)),
        fingerprint    BLOB    NOT NULL CHECK (length(fingerprint) = 32),
        summary        TEXT    NOT NULL,
        state          TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        received_at    INTEGER NOT NULL,
        settled_at     INTEGER,
        CHECK ((state = 'received') = (settled_at IS NULL))
    ) STRICT;
    INSERT INTO witness_commands_next
        SELECT command, kind, actor, lineage, history_lost, intent_version, fingerprint, summary,
               state, received_at, settled_at
        FROM witness_commands;
    DROP TABLE witness_commands;
    ALTER TABLE witness_commands_next RENAME TO witness_commands;
    CREATE INDEX witness_commands_received ON witness_commands (state, received_at);

    -- The stated arc of old serials (stated_old_*), and the arc of the quarantine row before
    -- (q_old_first, q_old_last) and after (q_new_first, q_new_last), from first forward to last.
    ALTER TABLE witness_command_rows ADD COLUMN stated_old_first INTEGER
        CHECK (stated_old_first IS NULL OR stated_old_first BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN stated_old_last INTEGER
        CHECK (stated_old_last IS NULL OR stated_old_last BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_old_first INTEGER
        CHECK (q_old_first IS NULL OR q_old_first BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_old_last INTEGER
        CHECK (q_old_last IS NULL OR q_old_last BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_new_first INTEGER
        CHECK (q_new_first IS NULL OR q_new_first BETWEEN 0 AND 4294967295);
    ALTER TABLE witness_command_rows ADD COLUMN q_new_last INTEGER
        CHECK (q_new_last IS NULL OR q_new_last BETWEEN 0 AND 4294967295);
";

const COLUMNS: &str = "command, kind, actor, lineage, history_lost, intent_version, fingerprint,
    summary, state, received_at, settled_at";

const ROW_COLUMNS: &str = "apex, old_first, old_serial, old_digest, old_version, old_state,
    new_first, new_serial, new_digest, new_version, new_state, stated_expire, q_old_until,
    q_old_expire, q_new_until, q_new_expire, stated_old_first, stated_old_last, q_old_first,
    q_old_last, q_new_first, q_new_last";

impl ControlStore {
    /// Write the audit row of the command `command` at `received` (step 1 of the audit), at `now`,
    /// with its intent whole. It holds the lineage and the mark of a lost history of `file`, the
    /// witness that the command writes to. The store syncs it before it answers.
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessCommandTaken`] for an id that the ledger holds,
    /// [`StoreError::WitnessCommandOpen`] while another audit row is at `received`, which a writer
    /// settles first, and [`StoreError::Refused`] for an actor past [`crate::MAX_TEXT`], an intent
    /// of more rows than the witness holds, and an apex of no wire form.
    pub fn record_witness_command(
        &self,
        command: [u8; 16],
        intent: &WitnessIntent,
        actor: &str,
        file: &WitnessFile,
        now: UnixSeconds,
    ) -> Result<WitnessAudit, StoreError> {
        if actor.len() > crate::MAX_TEXT {
            return Err(StoreError::refused(&"the actor of a command is too long"));
        }
        if intent.rows.len() > MAX_WITNESS_ROWS {
            return Err(StoreError::refused(
                &"the intent names more rows than the serial witness holds",
            ));
        }
        if intent
            .rows
            .iter()
            .any(|row| row.apex.is_empty() || row.apex.len() > 255)
        {
            return Err(StoreError::refused(&"an apex of the intent is no name"));
        }
        let audit = WitnessAudit {
            command,
            actor: actor.to_string(),
            lineage: file.lineage,
            history_lost: file.history_lost,
            intent: intent.clone(),
            summary: crate::witness::summary(intent),
            state: AuditState::Received,
            received_at: now,
            settled_at: None,
        };
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let taken: bool = transaction
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM witness_commands WHERE command = ?1)",
                params![command.as_slice()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading a witness command", &error))?;
        if taken {
            return Err(StoreError::WitnessCommandTaken {
                command: hex(&command),
            });
        }
        let open: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT command FROM witness_commands WHERE state = 'received' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a witness command", &error))?;
        if let Some(open) = open {
            return Err(StoreError::WitnessCommandOpen {
                command: hex(&open),
            });
        }
        transaction
            .execute(
                &format!(
                    "INSERT INTO witness_commands ({COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'received', ?9, NULL)"
                ),
                params![
                    command.as_slice(),
                    intent.kind.label(),
                    audit.actor,
                    audit.lineage.as_slice(),
                    audit.history_lost.map(UnixSeconds::value),
                    intent.version.number(),
                    intent.fingerprint().as_slice(),
                    audit.summary,
                    now.value(),
                ],
            )
            .map_err(|error| StoreError::failed("recording a witness command", &error))?;
        insert_rows(&transaction, command, intent)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("recording a witness command", &error))?;
        Ok(audit)
    }

    /// The audit row of `command` with its intent, or `None`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] for a row whose intent does not give its fingerprint, or of an
    /// intent version that this build does not know.
    pub fn witness_command(&self, command: [u8; 16]) -> Result<Option<WitnessAudit>, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let found = transaction
            .query_row(
                &format!("SELECT {COLUMNS} FROM witness_commands WHERE command = ?1"),
                params![command.as_slice()],
                read_head,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a witness command", &error))?
            .transpose()?;
        found.map(|head| with_rows(&transaction, head)).transpose()
    }

    /// Every audit row at `received`, oldest first, with its intent: what a writer of the witness
    /// settles before it writes. At most one is, because a second is refused.
    pub fn received_witness_commands(&self) -> Result<Vec<WitnessAudit>, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let heads: Vec<Head> = {
            let mut statement = transaction
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM witness_commands WHERE state = 'received'
                     ORDER BY received_at, command"
                ))
                .map_err(|error| StoreError::failed("reading the witness commands", &error))?;
            let heads = statement
                .query_map([], read_head)
                .map_err(|error| StoreError::failed("reading the witness commands", &error))?;
            heads
                .map(|head| {
                    head.map_err(|error| {
                        StoreError::failed("reading the witness commands", &error)
                    })?
                })
                .collect::<Result<_, _>>()?
        };
        heads
            .into_iter()
            .map(|head| with_rows(&transaction, head))
            .collect()
    }

    /// Settle the audit row of `command` as `state`, at `now`. A second settle with the same state
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for a settle as `Received`, for an id that the ledger does not
    /// hold, and for a row that settled already with another state.
    pub fn settle_witness_command(
        &self,
        command: [u8; 16],
        state: AuditState,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if state == AuditState::Received {
            return Err(StoreError::refused(
                &"a settle names a state other than received",
            ));
        }
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let found: Option<String> = transaction
            .query_row(
                "SELECT state FROM witness_commands WHERE command = ?1",
                params![command.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::failed("reading a witness command", &error))?;
        match found.as_deref().and_then(AuditState::from_label) {
            None => {
                return Err(StoreError::refused(
                    &"the ledger holds no witness command of the id",
                ));
            }
            Some(AuditState::Received) => {
                transaction
                    .execute(
                        "UPDATE witness_commands SET state = ?1, settled_at = ?2
                         WHERE command = ?3",
                        params![state.label(), now.value(), command.as_slice()],
                    )
                    .map_err(|error| StoreError::failed("settling a witness command", &error))?;
            }
            Some(same) if same == state => {}
            Some(_) => {
                return Err(StoreError::refused(
                    &"the witness command settled already, with another state",
                ));
            }
        }
        transaction
            .commit()
            .map_err(|error| StoreError::failed("settling a witness command", &error))
    }

    /// The mark `witness_since`: when the serial witness was made, or `None` where no start of
    /// this build made one.
    pub fn witness_since(&self) -> Result<Option<UnixSeconds>, StoreError> {
        let connection = self.lock();
        connection
            .query_row("SELECT at FROM witness_since WHERE one = 1", [], |row| {
                row.get(0).map(UnixSeconds::new)
            })
            .optional()
            .map_err(|error| StoreError::failed("reading the mark of the witness", &error))
    }

    /// Write the mark `witness_since` at `now`, where there is none, and give the mark that stands.
    /// A mark that stands keeps its time.
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(ledger: &state::ControlStore) {
    ///     let _ = ledger.mark_witness_since(1_000_i64);
    /// }
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// fn takes(ledger: &state::ControlStore) {
    ///     let _ = ledger.mark_witness_since(tadoru_core::UnixSeconds::new(1_000));
    /// }
    /// ```
    pub fn mark_witness_since(&self, now: UnixSeconds) -> Result<UnixSeconds, StoreError> {
        let connection = self.lock();
        connection
            .execute(
                "INSERT INTO witness_since (one, at) VALUES (1, ?1) ON CONFLICT (one) DO NOTHING",
                params![now.value()],
            )
            .map_err(|error| StoreError::failed("writing the mark of the witness", &error))?;
        connection
            .query_row("SELECT at FROM witness_since WHERE one = 1", [], |row| {
                row.get(0).map(UnixSeconds::new)
            })
            .map_err(|error| StoreError::failed("reading the mark of the witness", &error))
    }
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// Write the rows of `intent`, in order.
fn insert_rows(
    transaction: &Transaction<'_>,
    command: [u8; 16],
    intent: &WitnessIntent,
) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare(&format!(
            "INSERT INTO witness_command_rows (command, position, {ROW_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19, ?20, ?21, ?22, ?23, ?24)"
        ))
        .map_err(|error| StoreError::failed("recording the intent of a command", &error))?;
    for (position, row) in intent.rows.iter().enumerate() {
        let side = |side: &Option<WitnessContent>| {
            side.map(|side| {
                (
                    side.first.value(),
                    side.serial.value(),
                    side.digest.map(|digest| digest.to_vec()),
                    side.digest_version,
                    side.state.label(),
                )
            })
        };
        let (old, new) = (side(&row.old), side(&row.new));
        let arc_old = row
            .quarantine
            .and_then(|quarantine| quarantine.old)
            .and_then(|old| old.old);
        let arc_new = row.quarantine.and_then(|quarantine| quarantine.new.old);
        statement
            .execute(params![
                command.as_slice(),
                i64::try_from(position).unwrap_or(i64::MAX),
                row.apex,
                old.as_ref().map(|old| old.0),
                old.as_ref().map(|old| old.1),
                old.as_ref().and_then(|old| old.2.clone()),
                old.as_ref().map(|old| old.3),
                old.as_ref().map(|old| old.4),
                new.as_ref().map(|new| new.0),
                new.as_ref().map(|new| new.1),
                new.as_ref().and_then(|new| new.2.clone()),
                new.as_ref().map(|new| new.3),
                new.as_ref().map(|new| new.4),
                row.stated,
                row.quarantine
                    .and_then(|quarantine| quarantine.old)
                    .map(|old| old.until.value()),
                row.quarantine
                    .and_then(|quarantine| quarantine.old)
                    .and_then(|old| old.max_expire),
                row.quarantine
                    .map(|quarantine| quarantine.new.until.value()),
                row.quarantine
                    .and_then(|quarantine| quarantine.new.max_expire),
                row.stated_old.map(|arc| arc.first().value()),
                row.stated_old.map(|arc| arc.last().value()),
                arc_old.map(|arc| arc.first().value()),
                arc_old.map(|arc| arc.last().value()),
                arc_new.map(|arc| arc.first().value()),
                arc_new.map(|arc| arc.last().value()),
            ])
            .map_err(|error| StoreError::failed("recording the intent of a command", &error))?;
    }
    Ok(())
}

/// An audit row read with no intent yet: the row and its kind and fingerprint.
struct Head {
    audit: WitnessAudit,
    fingerprint: [u8; 32],
}

fn read_head(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Head, StoreError>> {
    let command: Vec<u8> = row.get(0)?;
    let (kind, state): (String, String) = (row.get(1)?, row.get(8)?);
    let (lineage, fingerprint): (Vec<u8>, Vec<u8>) = (row.get(3)?, row.get(6)?);
    let version: i64 = row.get(5)?;
    let unreadable =
        |problem: &str| StoreError::unreadable("witness_commands", hex(&command), problem);
    let built = (|| {
        let version = IntentVersion::from_number(version)
            .ok_or_else(|| unreadable("an intent of a version this build does not know"))?;
        Ok(Head {
            audit: WitnessAudit {
                command: <[u8; 16]>::try_from(command.as_slice())
                    .map_err(|_| unreadable("an id of another size"))?,
                actor: row.get(2).map_err(|error| unreadable(&error.to_string()))?,
                lineage: <[u8; 16]>::try_from(lineage.as_slice())
                    .map_err(|_| unreadable("a lineage of another size"))?,
                history_lost: row
                    .get::<_, Option<i64>>(4)
                    .map_err(|error| unreadable(&error.to_string()))?
                    .map(UnixSeconds::new),
                intent: WitnessIntent {
                    kind: WitnessCommandKind::from_label(&kind)
                        .ok_or_else(|| unreadable("an unknown kind"))?,
                    rows: Vec::new(),
                    version,
                },
                summary: row.get(7).map_err(|error| unreadable(&error.to_string()))?,
                state: AuditState::from_label(&state)
                    .ok_or_else(|| unreadable("an unknown state"))?,
                received_at: UnixSeconds::new(
                    row.get(9).map_err(|error| unreadable(&error.to_string()))?,
                ),
                settled_at: row
                    .get::<_, Option<i64>>(10)
                    .map_err(|error| unreadable(&error.to_string()))?
                    .map(UnixSeconds::new),
            },
            fingerprint: <[u8; 32]>::try_from(fingerprint.as_slice())
                .map_err(|_| unreadable("a fingerprint of another size"))?,
        })
    })();
    Ok(built)
}

/// One side of a row of an intent as the table holds it: F, W, the digest, its version and the
/// state.
type RawSide = (i64, i64, Option<Vec<u8>>, i64, String);

/// The columns of version 2 and 3 of a row of an intent, as the table holds them: the stated
/// EXPIRE, the deadline and the EXPIRE of the quarantine row before and after, then the stated arc
/// and the arc of the quarantine row before and after, each as its first and its last serial.
type RawExtra = [Option<i64>; 11];

/// What the columns of version 2 and 3 of a row give: the stated EXPIRE, the quarantine row and
/// the stated arc.
type Extra = (Option<u32>, Option<IntendedQuarantine>, Option<OldSerials>);

/// The stated EXPIRE, the quarantine row and the stated arc of `extra`, or `None` where the
/// columns do not fit their form: a value in a column of a later version, an EXPIRE or a serial
/// out of range, a side of the quarantine row before with no side after, an arc with one end, and
/// a side of version 3 with no arc.
fn extra_of(
    [
        stated,
        old_until,
        old_expire,
        new_until,
        new_expire,
        arcs @ ..,
    ]: RawExtra,
    version: IntentVersion,
) -> Option<Extra> {
    let expire = |value: Option<i64>| value.map(u32::try_from).transpose().ok();
    let arc = |first: Option<i64>, last: Option<i64>| -> Option<Option<OldSerials>> {
        match (first, last) {
            (None, None) => Some(None),
            (Some(first), Some(last)) => Some(Some(OldSerials::new(
                Serial::new(u32::try_from(first).ok()?),
                Serial::new(u32::try_from(last).ok()?),
            ))),
            _ => None,
        }
    };
    let [
        stated_first,
        stated_last,
        old_first,
        old_last,
        new_first,
        new_last,
    ] = arcs;
    let empty = |values: &[Option<i64>]| values.iter().all(Option::is_none);
    match version {
        IntentVersion::One if !empty(&[stated, old_until, old_expire, new_until, new_expire]) => {
            return None;
        }
        IntentVersion::One | IntentVersion::Two if !empty(&arcs) => return None,
        IntentVersion::One => return Some((None, None, None)),
        IntentVersion::Two | IntentVersion::Three => {}
    }
    let side = |until: Option<i64>,
                max_expire: Option<i64>,
                (first, last): (Option<i64>, Option<i64>)|
     -> Option<Option<QuarantineContent>> {
        let old = arc(first, last)?;
        match until {
            None => (max_expire.is_none() && old.is_none()).then_some(None),
            Some(until) => {
                if (version == IntentVersion::Three) != old.is_some() {
                    return None;
                }
                Some(Some(QuarantineContent {
                    until: UnixSeconds::new(until),
                    max_expire: expire(max_expire)?,
                    old,
                }))
            }
        }
    };
    let (old, new) = (
        side(old_until, old_expire, (old_first, old_last))?,
        side(new_until, new_expire, (new_first, new_last))?,
    );
    let quarantine = match (old, new) {
        (None, None) => None,
        (old, Some(new)) => Some(IntendedQuarantine { old, new }),
        (Some(_), None) => return None,
    };
    Some((expire(stated)?, quarantine, arc(stated_first, stated_last)?))
}

/// `head` with the rows of its intent, checked against its fingerprint.
fn with_rows(transaction: &Transaction<'_>, head: Head) -> Result<WitnessAudit, StoreError> {
    let Head {
        mut audit,
        fingerprint,
    } = head;
    let id = hex(&audit.command);
    let unreadable =
        |problem: &str| StoreError::unreadable("witness_command_rows", id.clone(), problem);
    let mut statement = transaction
        .prepare(&format!(
            "SELECT {ROW_COLUMNS} FROM witness_command_rows WHERE command = ?1 ORDER BY position"
        ))
        .map_err(|error| StoreError::failed("reading the intent of a command", &error))?;
    let rows = statement
        .query_map(params![audit.command.as_slice()], |row| {
            let side = |at: usize| -> rusqlite::Result<Option<RawSide>> {
                let first: Option<i64> = row.get(at)?;
                Ok(match first {
                    None => None,
                    Some(first) => Some((
                        first,
                        row.get(at + 1)?,
                        row.get(at + 2)?,
                        row.get(at + 3)?,
                        row.get(at + 4)?,
                    )),
                })
            };
            let mut extra: RawExtra = [None; 11];
            for (at, value) in extra.iter_mut().enumerate() {
                *value = row.get(11 + at)?;
            }
            Ok((row.get::<_, Vec<u8>>(0)?, side(1)?, side(6)?, extra))
        })
        .map_err(|error| StoreError::failed("reading the intent of a command", &error))?;
    let content = |side: Option<RawSide>| {
        side.map(|(first, serial, digest, version, state)| {
            Some(WitnessContent {
                first: Serial::new(u32::try_from(first).ok()?),
                serial: Serial::new(u32::try_from(serial).ok()?),
                digest: match digest {
                    None => None,
                    Some(digest) => Some(<[u8; 32]>::try_from(digest.as_slice()).ok()?),
                },
                digest_version: u16::try_from(version).ok()?,
                state: match state.as_str() {
                    "served" => WitnessState::Served,
                    "fenced" => WitnessState::Fenced,
                    _ => return None,
                },
            })
        })
    };
    let version = audit.intent.version;
    for row in rows {
        let (apex, old, new, extra) =
            row.map_err(|error| StoreError::failed("reading the intent of a command", &error))?;
        let old = content(old).map(|side| side.ok_or_else(|| unreadable("a side out of range")));
        let new = content(new).map(|side| side.ok_or_else(|| unreadable("a side out of range")));
        let (stated, quarantine, stated_old) = extra_of(extra, version).ok_or_else(|| {
            unreadable("a stated EXPIRE, a quarantine row or an arc out of its form")
        })?;
        audit.intent.rows.push(IntendedRow {
            apex,
            old: old.transpose()?,
            new: new.transpose()?,
            stated,
            quarantine,
            stated_old,
        });
    }
    if audit.intent.fingerprint() != fingerprint {
        return Err(unreadable("an intent that does not give its fingerprint"));
    }
    Ok(audit)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
