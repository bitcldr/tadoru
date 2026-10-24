//! The read of a row of `record_changes` (ADR-095, Decision 6).
//!
//! The ledger is the node's own file, but the read does not take its `CHECK`s on trust: it bounds
//! each column before it reads it, takes the exact columns that the result needs and no other, and
//! holds each value to its type. A row that breaks any of these is unreadable, never a guess.

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension as _};
use tadoru_core::CommandId;

use super::super::{ControlStore, JournalPlace, hex};
use super::kinds::{
    AnswerBody, Excerpt, ProblemStatus, RecordChange, RecordKey, RecordList, RecordOutcome,
    RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled, RecordsVersion,
    RefusedLine, answers_at, is_caller, is_precondition,
};
use crate::error::StoreError;

impl ControlStore {
    /// The row of the key `key`, where it answers at `now` ([`super::RECORD_CHANGE_WINDOW`]) and is
    /// of the current era. A row past its window is `None` before any other column of it is read,
    /// so a row past its window that does not read is `None` too. A row of an earlier era is
    /// `None`, and a row whose era is not one that the ledger has had is
    /// [`StoreError::Unreadable`]. A row inside it that does not read, or whose
    /// command, zone or witnesses break the rules of migration 10, is
    /// [`StoreError::Unreadable`]. The probes and the read share one snapshot.
    pub fn stored_record_change(
        &self,
        key: &RecordKey,
        now: i64,
    ) -> Result<Option<RecordChange>, StoreError> {
        self.stored_record_change_between(key, now, &mut || {})
    }

    /// [`ControlStore::stored_record_change`], with `between` run after the probe of the window,
    /// so a test writes through another connection there.
    fn stored_record_change_between(
        &self,
        key: &RecordKey,
        now: i64,
        between: &mut dyn FnMut(),
    ) -> Result<Option<RecordChange>, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("reading a record change", &error))?;
        stored_between(&transaction, key, now, between)
    }

    /// The row of the key `key` as the ledger holds it, whatever its window and of any era the
    /// ledger has had, with every other rule of [`ControlStore::stored_record_change`]: for the
    /// try of a result that a change still owes, which compares the row and builds its answer from
    /// it (task 7a of `09-authoritative-zones/07-zone-types.md`). A repeat of a request never reads
    /// a row this way, because a row past its window or of an earlier era answers no repeat.
    /// `None` where no row has the key. A row that does not read is [`StoreError::Unreadable`].
    pub fn record_change_of(&self, key: &RecordKey) -> Result<Option<RecordChange>, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| StoreError::failed("reading a record change", &error))?;
        raw_record_change(&transaction, key)
    }
}

/// The octets that each column of a row can hold at most, by the bounds of migration 9. Each is
/// measured without the value being read.
pub(super) const BOUNDED: &str = "coalesce(octet_length(r.command), 0) <= 73
    AND coalesce(octet_length(r.caller), 0) <= 255
    AND coalesce(octet_length(r.fingerprint), 0) <= 32
    AND coalesce(octet_length(r.precondition), 0) <= 1024
    AND coalesce(octet_length(r.result), 0) <= 9
    AND coalesce(octet_length(r.journal), 0) <= 16
    AND coalesce(octet_length(r.outcomes), 0) <= 1000
    AND coalesce(octet_length(r.version), 0) <= 16
    AND coalesce(octet_length(r.rule), 0) <= 64
    AND coalesce(octet_length(r.list), 0) <= 8
    AND coalesce(octet_length(r.excerpt), 0) <= 200
    AND coalesce(octet_length(r.body), 0) <= 16384";

/// The rules of migration 10 between a row and the tables beside it that stay true once the row
/// is written: its command, of origin `api` with no revision and no generation, its one zone, and
/// its places: `applied` exactly its own place with the highest sequence at or past it, `pending`
/// none but its own, and every other result none.
///
/// The state and the problem of the command follow its result, as the trigger of migration 10
/// has them: `received` with no problem for `pending`, `activated` with none for `applied` and
/// `unchanged`, and `failed` with a problem for the rest, the problem of `unknown` after "the
/// outcome is not known". A row of `applied`, `failed` or `unknown` can have its command at
/// `received` with no problem too, because a settlement that broke the order commits it so, and
/// the repair moves it on. A result that writes no journal settles its command in the transaction
/// of its row, so it is never at `received`. A problem is text of 4,096 octets at most, as the
/// store cuts it. Every other state, problem or pairing is unreadable.
pub(super) const RELATED: &str = "EXISTS (SELECT 1 FROM commands c
                  WHERE c.id = r.command AND c.origin = 'api'
                    AND c.revision IS NULL AND c.generation IS NULL
                    AND typeof(c.problem) IN ('null', 'text')
                    AND coalesce(octet_length(c.problem), 0) <= 4096
                    AND CASE c.state
                          WHEN 'received' THEN c.problem IS NULL
                            AND r.result IN ('pending', 'applied', 'failed', 'unknown')
                          WHEN 'activated' THEN c.problem IS NULL
                            AND r.result IN ('applied', 'unchanged')
                          WHEN 'failed' THEN c.problem IS NOT NULL
                            AND r.result IN ('not_held', 'refused', 'failed', 'unknown')
                            AND (r.result <> 'unknown'
                                 OR substr(c.problem, 1, 24) = 'the outcome is not known')
                          ELSE 0
                        END)
    AND (SELECT count(*) FROM command_zones z WHERE z.command = r.command) = 1
    AND CASE r.result
          WHEN 'applied' THEN
            (SELECT count(*) FROM journal_places p WHERE p.command = r.command) = 1
            AND EXISTS (SELECT 1 FROM journal_places p
                         WHERE p.command = r.command AND p.journal = r.journal
                           AND p.sequence = r.sequence)
            AND EXISTS (SELECT 1 FROM journal_highest h
                         WHERE h.journal = r.journal AND h.sequence >= r.sequence)
          WHEN 'pending' THEN
            NOT EXISTS (SELECT 1 FROM journal_places p
                         WHERE p.command = r.command
                           AND (p.journal IS NOT r.journal OR p.sequence IS NOT r.sequence))
          ELSE NOT EXISTS (SELECT 1 FROM journal_places p WHERE p.command = r.command)
        END";

// The bound of a problem in `RELATED`.
const _: () = assert!(super::super::MAX_TEXT == 4096);

/// Which columns past the request `result` needs (`y`), refuses (`n`) or takes or leaves (`o`), in
/// the order `settled_at`, `journal`, `sequence`, `outcomes`, `serial`, `version`, `rule`,
/// `list`, `line`, `excerpt`, `status`, `body`. The list, the index and the excerpt of a refusal
/// come together.
fn shape_of(result: &str) -> Option<&'static str> {
    Some(match result {
        "pending" => "nyyyynnnnnnn",
        "applied" => "yyyyyonnnnyy",
        "unchanged" => "ynnyyynnnnyy",
        "not_held" => "ynnnnnnnnnyy",
        "refused" => "ynnnnnyoooyy",
        "failed" | "unknown" => "yyynnnnnnnyy",
        _ => return None,
    })
}

/// The row of `key` where it answers at `now`, read through `connection` in the transaction that
/// the caller holds, so the probes and the read share one snapshot. `between` runs after the probe
/// of the window, so a test writes through another connection there.
pub(super) fn stored_between(
    connection: &Connection,
    key: &RecordKey,
    now: i64,
    between: &mut dyn FnMut(),
) -> Result<Option<RecordChange>, StoreError> {
    let broken =
        |problem: &str| StoreError::unreadable("record_changes", hex(&key.octets()), problem);
    let failed = |error: rusqlite::Error| StoreError::failed("reading a record change", &error);
    let id = key.octets();
    let settled = connection
        .query_row(
            "SELECT settled_at, CASE WHEN typeof(era) = 'integer' THEN era END,
                    (SELECT era FROM record_change_era WHERE id = 1)
             FROM record_changes WHERE key_id = ?1",
            [id.as_slice()],
            |row| {
                Ok((
                    row.get_ref(0)?.as_i64_or_null(),
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(failed)?;
    let Some((settled, of, era)) = settled else {
        return Ok(None);
    };
    let settled = settled.map_err(|_| broken("a time of settlement that is no number"))?;
    if !answers_at(settled, now) {
        return Ok(None);
    }
    // A row of an earlier era, from before a restore, never answers.
    match of.filter(|of| (1..=era).contains(of)) {
        None => return Err(broken("an era that the ledger has not had")),
        Some(of) if of < era => return Ok(None),
        Some(_) => {}
    }
    between();
    raw_record_change(connection, key)
}

/// The row of `key` whatever its window, read through `connection` in the transaction that the
/// caller holds, with every rule of the read but the window: for the settlement and the repair,
/// which reach a row that no longer answers. The current era of the ledger is held to a whole
/// number of 1 or more first, and a row past it is unreadable. `None` where the key has no row.
pub(super) fn raw_record_change(
    connection: &Connection,
    key: &RecordKey,
) -> Result<Option<RecordChange>, StoreError> {
    let broken =
        |problem: &str| StoreError::unreadable("record_changes", hex(&key.octets()), problem);
    let failed = |error: rusqlite::Error| StoreError::failed("reading a record change", &error);
    let id = key.octets();
    // The bounds first, alone: a column past its bound is never read, and the probe of the
    // relations below reads columns of the row.
    let bounded = connection
        .query_row(
            &format!("SELECT {BOUNDED} FROM record_changes r WHERE r.key_id = ?1"),
            [id.as_slice()],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .map_err(failed)?;
    let Some(bounded) = bounded else {
        return Ok(None);
    };
    if !bounded {
        return Err(broken("a column past its bound"));
    }
    // The current era, held to its type in this transaction before a row is compared with it:
    // SQLite counts an integer between 1 and a TEXT, a REAL or a BLOB that reads as a number, so a
    // damaged era would let a row of any era through (review B4C-001).
    let era: Option<i64> = connection
        .query_row(
            "SELECT CASE WHEN typeof(era) = 'integer' AND era >= 1 THEN era END
             FROM record_change_era WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(failed)?
        .flatten();
    let Some(era) = era else {
        return Err(StoreError::unreadable(
            "record_change_era",
            String::from("1"),
            "a current era that is not a whole number of 1 or more",
        ));
    };
    let kept = connection
        .query_row(
            "SELECT typeof(r.era) = 'integer'
                    AND r.era BETWEEN 1 AND ?2
                    AND typeof(r.counts_shared_quotas) = 'integer'
                    AND r.counts_shared_quotas IN (0, 1)
             FROM record_changes r WHERE r.key_id = ?1",
            rusqlite::params![id.as_slice(), era],
            |row| row.get::<_, bool>(0),
        )
        .map_err(failed)?;
    if !kept {
        return Err(broken(
            "an era or a flag of the quotas that a row does not keep",
        ));
    }
    let related = connection
        .query_row(
            &format!("SELECT {RELATED} FROM record_changes r WHERE r.key_id = ?1"),
            [id.as_slice()],
            |row| row.get::<_, bool>(0),
        )
        .map_err(failed)?;
    if !related {
        return Err(broken(
            "a command, a zone or a witness that its row does not have",
        ));
    }
    let row = connection
        .query_row(
            "SELECT command, caller, fingerprint, precondition, revision, result, settled_at,
                    journal, sequence, outcomes, serial, version, rule, list, line, excerpt,
                    status, body
             FROM record_changes WHERE key_id = ?1",
            [id.as_slice()],
            |row| Ok(Raw::of(row)),
        )
        .map_err(failed)?
        .map_err(broken)?;
    row.read(key).map(Some).map_err(broken)
}

/// A column as the read takes it.
#[derive(Debug)]
enum Value {
    Text(String),
    Blob(Vec<u8>),
    Integer(i64),
}

/// The columns of a row, each held to text, blob or integer as the table has it.
pub(super) struct Raw {
    command: String,
    caller: String,
    fingerprint: Vec<u8>,
    precondition: Option<String>,
    revision: i64,
    result: String,
    /// The columns past the request, in the order of [`shape_of`].
    rest: [Option<Value>; 12],
}

impl Raw {
    /// The columns of the canonical read, at the indexes 0 to 17 of `row`, in the order of the
    /// statement of [`raw_record_change`].
    pub(super) fn of(row: &rusqlite::Row<'_>) -> Result<Self, &'static str> {
        let value = |index: usize| -> Result<Option<Value>, &'static str> {
            Ok(
                match row
                    .get_ref(index)
                    .map_err(|_| "a column that does not read")?
                {
                    ValueRef::Null => None,
                    ValueRef::Integer(number) => Some(Value::Integer(number)),
                    ValueRef::Text(text) => Some(Value::Text(
                        std::str::from_utf8(text)
                            .map_err(|_| "a text that is not UTF-8")?
                            .to_string(),
                    )),
                    ValueRef::Blob(octets) => Some(Value::Blob(octets.to_vec())),
                    ValueRef::Real(_) => return Err("a column of a type that the table has not"),
                },
            )
        };
        let text = |index: usize| match value(index)? {
            Some(Value::Text(text)) => Ok(text),
            _ => Err("a text column that holds no text"),
        };
        let precondition = match value(3)? {
            None => None,
            Some(Value::Text(text)) => Some(text),
            Some(_) => return Err("a precondition that is no text"),
        };
        let fingerprint = match value(2)? {
            Some(Value::Blob(octets)) => octets,
            _ => return Err("a fingerprint that is no blob"),
        };
        let revision = match value(4)? {
            Some(Value::Integer(number)) => number,
            _ => return Err("a revision that is no number"),
        };
        let mut rest: [Option<Value>; 12] = Default::default();
        for (slot, index) in rest.iter_mut().zip(6..) {
            *slot = value(index)?;
        }
        Ok(Self {
            command: text(0)?,
            caller: text(1)?,
            fingerprint,
            precondition,
            revision,
            result: text(5)?,
            rest,
        })
    }

    /// The row of `key` that the columns give, or why they do not read.
    pub(super) fn read(self, key: &RecordKey) -> Result<RecordChange, &'static str> {
        let shape = shape_of(&self.result).ok_or("a result that this build does not know")?;
        for (value, want) in self.rest.iter().zip(shape.bytes()) {
            match (value, want) {
                (Some(_), b'n') => return Err("a column that its result does not hold"),
                (None, b'y') => return Err("a result without a column that it needs"),
                _ => {}
            }
        }
        if !key.names(&self.command) {
            return Err("a command id that does not name its key");
        }
        if !is_caller(&self.caller) {
            return Err("a caller that a row does not keep");
        }
        if self
            .precondition
            .as_deref()
            .is_some_and(|text| !is_precondition(text))
        {
            return Err("a precondition that a row does not keep");
        }
        let [
            settled_at,
            journal,
            sequence,
            outcomes,
            serial,
            version,
            rule,
            list,
            line,
            excerpt,
            status,
            body,
        ] = self.rest;
        let integer = |value: Option<Value>| match value {
            Some(Value::Integer(number)) => Ok(number),
            _ => Err("an integer column that holds no number"),
        };
        let blob = |value: Option<Value>| match value {
            Some(Value::Blob(octets)) => Ok(octets),
            _ => Err("a blob column that holds no blob"),
        };
        let text = |value: Option<Value>| match value {
            Some(Value::Text(text)) => Ok(text),
            _ => Err("a text column that holds no text"),
        };
        let place = |journal, sequence| -> Result<RecordPlace, &'static str> {
            JournalPlace::from_row(&blob(journal)?, integer(sequence)?)
                .ok()
                .and_then(RecordPlace::new)
                .ok_or("a broken place")
        };
        let counted = |outcomes, serial| -> Result<RecordOutcomes, &'static str> {
            let lines = blob(outcomes)?
                .into_iter()
                .map(RecordOutcome::from_octet)
                .collect::<Option<Vec<_>>>()
                .ok_or("an outcome that no line has")?;
            let serial = u32::try_from(integer(serial)?).map_err(|_| "a serial past its range")?;
            RecordOutcomes::new(lines, serial).ok_or("outcomes past their bound")
        };
        let version_of = |value: Option<Value>| -> Result<RecordsVersion, &'static str> {
            let octets: [u8; 16] = blob(value)?
                .try_into()
                .map_err(|_| "a version that is not 16 octets")?;
            Ok(RecordsVersion::new(octets))
        };
        let result = if self.result == "pending" {
            RecordResult::Pending {
                place: place(journal, sequence)?,
                outcomes: counted(outcomes, serial)?,
            }
        } else {
            let status = integer(status)?;
            let fixed = |want: i64, settled: RecordSettled| {
                (status == want)
                    .then_some(settled)
                    .ok_or("a status that its result does not have")
            };
            let problem = || {
                u16::try_from(status)
                    .ok()
                    .and_then(ProblemStatus::new)
                    .ok_or("a status that a refusal does not have")
            };
            let settled = match self.result.as_str() {
                "applied" => fixed(
                    200,
                    RecordSettled::Applied {
                        place: place(journal, sequence)?,
                        outcomes: counted(outcomes, serial)?,
                        version: version
                            .map(|version| version_of(Some(version)))
                            .transpose()?,
                    },
                )?,
                "unchanged" => fixed(
                    200,
                    RecordSettled::Unchanged {
                        outcomes: counted(outcomes, serial)?,
                        version: version_of(version)?,
                    },
                )?,
                "not_held" => fixed(404, RecordSettled::NotHeld)?,
                "unknown" => fixed(
                    500,
                    RecordSettled::Unknown {
                        place: place(journal, sequence)?,
                    },
                )?,
                "failed" => RecordSettled::Failed {
                    place: place(journal, sequence)?,
                    status: problem()?,
                },
                _ => {
                    let line = match (list, line, excerpt) {
                        (None, None, None) => None,
                        (Some(list), Some(index), Some(excerpt)) => {
                            let list = RecordList::from_label(&text(Some(list))?)
                                .ok_or("a list that this build does not know")?;
                            let index = u16::try_from(integer(Some(index))?)
                                .map_err(|_| "an index past its range")?;
                            let raw = text(Some(excerpt))?;
                            let excerpt = Excerpt::new(&raw).filter(|cut| cut.as_str() == raw);
                            let excerpt = excerpt.ok_or("an excerpt that a row does not keep")?;
                            Some(
                                RefusedLine::new(list, index, excerpt)
                                    .ok_or("an index past its range")?,
                            )
                        }
                        _ => return Err("a part of the line of a refusal and not the rest"),
                    };
                    RecordSettled::Refused {
                        refusal: RecordRefusal::new(&text(rule)?, line)
                            .ok_or("a rule that is no token")?,
                        status: problem()?,
                    }
                }
            };
            RecordResult::Settled {
                at: integer(settled_at)?,
                body: AnswerBody::new(blob(body)?).ok_or("a body past its bound")?,
                settled,
            }
        };
        Ok(RecordChange {
            key: *key,
            command: CommandId::new(self.command).ok_or("an empty command id")?,
            caller: self.caller,
            fingerprint: self
                .fingerprint
                .try_into()
                .map_err(|_| "a fingerprint that is not 32 octets")?,
            precondition: self.precondition,
            revision: u64::try_from(self.revision)
                .ok()
                .filter(|revision| *revision >= 1)
                .ok_or("a revision below 1")?,
            result,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::super::{ControlStore, JournalPlace};
    use super::super::kinds::{
        AnswerBody, Excerpt, ProblemStatus, RECORD_CHANGE_WINDOW, RecordKey, RecordList,
        RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled,
        RecordsVersion, RefusedLine,
    };
    use super::super::tests::{
        command_of, insert_command, key, row_sql, whole, without_the_prefix_rule,
    };
    use crate::error::StoreError;

    /// Write the row of `octet` at `result` through SQL, after its command, as the triggers let
    /// it in: a result past pending goes in pending, then settles with its witnesses in one
    /// transaction. `extra` are columns beside those that the result needs.
    fn written(store: &ControlStore, octet: u8, result: &str, extra: &[(&str, &str)]) {
        let id = command_of(key(octet));
        let (state, problem) = match result {
            "pending" | "applied" | "failed" | "unknown" => ("received", None),
            "unchanged" => ("activated", None),
            _ => ("failed", Some("refused")),
        };
        insert_command(store, &id, state, problem);
        let start = if state == "received" {
            "pending"
        } else {
            result
        };
        let journal = format!("{octet:02x}").repeat(16);
        let mut columns = whole(start);
        if start == "pending" {
            columns.push(("journal", format!("x'{journal}'")));
        }
        let late: Vec<(&str, String)> = extra
            .iter()
            .map(|(name, value)| (*name, value.to_string()))
            .collect();
        if start != "pending" {
            columns.extend(late.iter().cloned());
        }
        let mut connection = store.lock_for_tests();
        let transaction = connection.transaction().unwrap();
        transaction
            .execute(&row_sql(octet, start, &columns), [])
            .unwrap();
        let answer = "settled_at = 100, body = x'7b7d'";
        let more: String = late
            .iter()
            .map(|(name, value)| format!(", {name} = {value}"))
            .collect();
        let (settle, state, problem) = match result {
            "applied" => {
                transaction
                    .execute_batch(&format!(
                        "INSERT INTO journal_places VALUES ('{id}', x'{journal}', 3);
                         INSERT OR REPLACE INTO journal_highest VALUES (x'{journal}', 3);"
                    ))
                    .unwrap();
                let settle = format!("result = 'applied', status = 200, {answer}{more}");
                (settle, "activated", None)
            }
            "failed" | "unknown" => (
                format!(
                    "result = '{result}', outcomes = NULL, serial = NULL, status = 500, {answer}"
                ),
                "failed",
                Some("the outcome is not known: a test"),
            ),
            _ => (String::new(), "", None),
        };
        if !settle.is_empty() {
            transaction
                .execute(
                    &format!("UPDATE record_changes SET {settle} WHERE command = ?1"),
                    [&id],
                )
                .unwrap();
            transaction
                .execute(
                    "UPDATE commands SET state = ?2, problem = ?3, finished_at = 100 WHERE id = ?1",
                    rusqlite::params![id, state, problem],
                )
                .unwrap();
        }
        transaction.commit().unwrap();
    }

    fn record_key(octet: u8) -> RecordKey {
        RecordKey::new(key(octet))
    }

    /// Each result reads back as the ledger holds it, with the request of its row: `applied`
    /// with a version and with none, a refusal with its line and one at `409` with none. A settled
    /// row answers inside its window and not past it, a pending row has no end, and a key with no
    /// row reads as none.
    #[test]
    fn each_result_reads_back_in_its_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let place = |octet: u8| {
            RecordPlace::new(JournalPlace {
                journal: [octet; 16],
                sequence: 3,
            })
            .unwrap()
        };
        let outcomes = || {
            let lines = vec![
                RecordOutcome {
                    list: RecordList::Add,
                    acted: false,
                },
                RecordOutcome {
                    list: RecordList::Add,
                    acted: true,
                },
            ];
            RecordOutcomes::new(lines, 2026102001).unwrap()
        };
        let settled = |settled| RecordResult::Settled {
            at: 100,
            body: AnswerBody::new(b"{}".to_vec()).unwrap(),
            settled,
        };
        let problem = |status| ProblemStatus::new(status).unwrap();
        let version = RecordsVersion::new([5; 16]);
        let line = RefusedLine::new(
            RecordList::SetTtl,
            999,
            Excerpt::new("www IN A 192.0.2.1").unwrap(),
        );
        let refusal = |line| RecordRefusal::new("lifetime-differs", line).unwrap();
        let five = format!("x'{}'", "05".repeat(16));
        type Case<'a> = (u8, &'a str, Vec<(&'a str, &'a str)>, RecordResult);
        let cases: Vec<Case<'_>> = vec![
            (
                1,
                "pending",
                vec![],
                RecordResult::Pending {
                    place: place(1),
                    outcomes: outcomes(),
                },
            ),
            (
                2,
                "applied",
                vec![],
                settled(RecordSettled::Applied {
                    place: place(2),
                    outcomes: outcomes(),
                    version: None,
                }),
            ),
            (
                3,
                "applied",
                vec![("version", &five)],
                settled(RecordSettled::Applied {
                    place: place(3),
                    outcomes: outcomes(),
                    version: Some(version),
                }),
            ),
            (
                4,
                "unchanged",
                vec![],
                settled(RecordSettled::Unchanged {
                    outcomes: outcomes(),
                    version,
                }),
            ),
            (5, "not_held", vec![], settled(RecordSettled::NotHeld)),
            (
                6,
                "refused",
                vec![
                    ("list", "'set_ttl'"),
                    ("line", "999"),
                    ("excerpt", "'www IN A 192.0.2.1'"),
                ],
                settled(RecordSettled::Refused {
                    refusal: refusal(line),
                    status: problem(422),
                }),
            ),
            (
                7,
                "refused",
                vec![("status", "409")],
                settled(RecordSettled::Refused {
                    refusal: refusal(None),
                    status: problem(409),
                }),
            ),
            (
                8,
                "failed",
                vec![],
                settled(RecordSettled::Failed {
                    place: place(8),
                    status: problem(500),
                }),
            ),
            (
                9,
                "unknown",
                vec![],
                settled(RecordSettled::Unknown { place: place(9) }),
            ),
        ];
        let end = 100 + RECORD_CHANGE_WINDOW;
        for (octet, result, extra, expected) in cases {
            written(&store, octet, result, &extra);
            let row = store
                .stored_record_change(&record_key(octet), 100)
                .unwrap()
                .unwrap();
            assert_eq!(row.result(), &expected, "{result} {extra:?}");
            assert_eq!(row.command().as_str(), command_of(key(octet)));
            assert_eq!(
                (
                    row.caller(),
                    row.fingerprint(),
                    row.precondition(),
                    row.revision()
                ),
                ("account-1", [0x11; 32], None, 4)
            );
            let late = store
                .stored_record_change(&record_key(octet), end - 1)
                .unwrap();
            assert!(late.is_some(), "{result}");
            let past = store.stored_record_change(&record_key(octet), end).unwrap();
            assert_eq!(past.is_some(), result == "pending", "{result}");
        }
        assert_eq!(
            store.stored_record_change(&record_key(10), 100).unwrap(),
            None
        );

        // A precondition reads back as the row keeps it.
        let id = command_of(key(11));
        insert_command(&store, &id, "activated", None);
        let mut columns = whole("unchanged");
        columns.push(("precondition", "'\"5f0c\", \"77aa\"'".to_string()));
        store
            .lock_for_tests()
            .execute(&row_sql(11, "unchanged", &columns), [])
            .unwrap();
        let row = store
            .stored_record_change(&record_key(11), 100)
            .unwrap()
            .unwrap();
        assert_eq!(row.precondition(), Some("\"5f0c\", \"77aa\""));
    }

    /// A row that the `CHECK`s and the triggers would refuse, written past them, is unreadable
    /// inside its window, and none past it, before any other column is read. Each case breaks one
    /// rule of the read: a column that its result does not hold or lacks, a status, a request, a
    /// bound or an encoding.
    #[test]
    fn a_row_that_breaks_a_rule_is_unreadable_and_none_past_its_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        store
            .lock_for_tests()
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 PRAGMA foreign_keys = OFF;
                 DROP TRIGGER record_change_starts_unsettled;",
            )
            .unwrap();
        // The result, the column, its value as SQL, and the start of the problem that the read
        // names. `B<n>` is a blob of `n` zero octets, and `K` the command id of another key.
        let cases = "
            refused | list | 'add' | a part of the line
            refused | status | 429 | a status that a refusal
            refused | rule | 'Lifetime' | a rule that is no token
            refused | excerpt | 'AAAAA' | a column past its bound
            not_held | journal | B16 | a column that its result
            not_held | status | 200 | a status that its result
            unchanged | status | 201 | a status that its result
            unknown | status | 503 | a status that its result
            failed | status | 503 | a status that a refusal
            unchanged | version | B15 | a version that is not 16
            unchanged | outcomes | x'0a' | an outcome that no line has
            unchanged | outcomes | B1001 | a column past its bound
            unchanged | serial | 4294967296 | a serial past its range
            unchanged | body | B16385 | a column past its bound
            unchanged | revision | 0 | a revision below 1
            unchanged | command | K | a command id
            unchanged | caller | '' | a caller
            unchanged | caller | 'a' || char(0) | a caller
            unchanged | precondition | '\"a\"' || char(10) | a precondition
            unchanged | fingerprint | B31 | a fingerprint
            unchanged | result | 'other' | a command, a zone or a witness
            failed | journal | B15 | a broken place
            failed | sequence | -1 | a broken place
        ";
        let value = |text: &str| match text {
            "K" => format!("'{}'", command_of(key(99))),
            "'AAAAA'" => format!("'{}'", "a".repeat(201)),
            blob if blob.starts_with('B') => {
                format!("x'{}'", "00".repeat(blob[1..].parse::<usize>().unwrap()))
            }
            other => other.to_string(),
        };
        let cases: Vec<(&str, &str, String, &str)> = cases
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                let parts: Vec<&str> = line.split(" | ").collect();
                (parts[0], parts[1], value(parts[2]), parts[3])
            })
            .collect();
        insert_command(&store, &command_of(key(99)), "activated", None);
        for (index, (result, column, value, problem)) in cases.into_iter().enumerate() {
            let octet = u8::try_from(index + 1).unwrap();
            // The command at the state that follows the result, so the case breaks its own rule.
            let (state, reason) = match result {
                "unknown" => ("failed", Some("the outcome is not known: a test")),
                "refused" | "not_held" | "failed" => ("failed", Some("a test")),
                _ => ("activated", None),
            };
            insert_command(&store, &command_of(key(octet)), state, reason);
            let mut columns = whole(result);
            columns.push((column, value.clone()));
            let sql = row_sql(octet, result, &columns);
            store.lock_for_tests().execute(&sql, []).unwrap();
            let read = store.stored_record_change(&record_key(octet), 100);
            let unreadable = matches!(
                &read,
                Err(StoreError::Unreadable { table: "record_changes", problem: found, .. })
                    if found.starts_with(problem)
            );
            assert!(unreadable, "{result} {column} {value}: {read:?}");
            let past = store.stored_record_change(&record_key(octet), 100 + RECORD_CHANGE_WINDOW);
            assert_eq!(past.unwrap(), None, "{result} {column}");
        }
        // A pending row has no window, so a broken one is unreadable at every time.
        insert_command(&store, &command_of(key(200)), "received", None);
        let mut columns = whole("pending");
        columns.push(("status", "200".into()));
        store
            .lock_for_tests()
            .execute(&row_sql(200, "pending", &columns), [])
            .unwrap();
        let read = store.stored_record_change(&record_key(200), i64::MAX);
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{read:?}"
        );
    }

    /// A row whose command, zone or witnesses break the rules of migration 10 that stay true is
    /// unreadable inside its window, with the triggers dropped: `applied` with no place of its
    /// command, at another place, or with no highest sequence at or past it, `failed` with a place
    /// of its command, and a command of another origin, with a revision, with no zone or with two.
    #[test]
    fn a_row_that_breaks_a_rule_of_its_tables_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        // The rules of migration 10 alone: the prefix rule of migration 12 comes first otherwise.
        without_the_prefix_rule(&store);
        let journal = "07".repeat(16);
        let cases: [(&str, &[&str]); 14] = [
            ("applied", &[]),
            (
                "applied",
                &[
                    "PLACE",
                    "HIGHEST",
                    "INSERT INTO journal_places VALUES (?1, x'JJ', 5)",
                ],
            ),
            (
                "unknown",
                &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
            ),
            (
                "unchanged",
                &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
            ),
            (
                "pending",
                &["INSERT INTO journal_places VALUES (?1, x'JJ', 9)"],
            ),
            (
                "unchanged",
                &["UPDATE commands SET generation = x'00' WHERE id = ?1"],
            ),
            (
                "applied",
                &[
                    "INSERT INTO journal_places VALUES (?1, x'JJ', 4)",
                    "HIGHEST",
                ],
            ),
            (
                "applied",
                &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
            ),
            (
                "applied",
                &["PLACE", "INSERT INTO journal_highest VALUES (x'JJ', 2)"],
            ),
            (
                "failed",
                &["INSERT INTO journal_places VALUES (?1, x'JJ', 3)"],
            ),
            (
                "unchanged",
                &["UPDATE commands SET origin = 'filesystem' WHERE id = ?1"],
            ),
            (
                "unchanged",
                &["UPDATE commands SET revision = 7 WHERE id = ?1"],
            ),
            (
                "unchanged",
                &["DELETE FROM command_zones WHERE command = ?1"],
            ),
            (
                "unchanged",
                &["INSERT INTO command_zones VALUES (?1, 'other-test')"],
            ),
        ];
        store
            .lock_for_tests()
            .execute_batch(
                "DROP TRIGGER record_change_starts_unsettled;
                 DROP TRIGGER record_change_state_follows_result;
                 DROP TRIGGER record_change_zone_stays_on_insert;
                 DROP TRIGGER record_change_zone_stays_on_delete;
                 DROP TRIGGER record_change_place_on_insert;
                 DROP TRIGGER record_change_place_on_delete;
                 DELETE FROM journal_highest;",
            )
            .unwrap();
        for (index, (result, changes)) in cases.into_iter().enumerate() {
            let octet = u8::try_from(index + 1).unwrap();
            let id = command_of(key(octet));
            let state = if result == "failed" {
                "failed"
            } else {
                "activated"
            };
            insert_command(&store, &id, state, (state == "failed").then_some("x"));
            let mut columns = whole(result);
            if result == "applied" {
                columns.push(("journal", format!("x'{journal}'")));
            }
            let connection = store.lock_for_tests();
            connection
                .execute(&row_sql(octet, result, &columns), [])
                .unwrap();
            connection
                .execute("DELETE FROM journal_highest", [])
                .unwrap();
            for change in changes {
                let change = match *change {
                    "PLACE" => "INSERT INTO journal_places VALUES (?1, x'JJ', 3)",
                    "HIGHEST" => "INSERT INTO journal_highest VALUES (x'JJ', 9)",
                    other => other,
                }
                .replace("JJ", &journal);
                if change.contains("?1") {
                    connection.execute(&change, [&id]).unwrap();
                } else {
                    connection.execute(&change, []).unwrap();
                }
            }
            drop(connection);
            let read = store.stored_record_change(&record_key(octet), 100);
            let related = matches!(
                &read,
                Err(StoreError::Unreadable { problem, .. })
                    if problem.starts_with("a command, a zone or a witness")
            );
            assert!(related, "{result} {changes:?}: {read:?}");
            store
                .lock_for_tests()
                .execute("DELETE FROM journal_places", [])
                .unwrap();
        }
    }

    /// A settled row past its window is none though a column of it holds more than the longest
    /// value that the connection takes, so the read never takes the value. Inside its window the
    /// bound refuses it, measured, not read.
    #[test]
    fn a_row_past_its_window_is_none_before_its_values_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let id = command_of(key(1));
        insert_command(&store, &id, "activated", None);
        let mut columns = whole("unchanged");
        columns.push(("caller", format!("'{}'", "c".repeat(5000))));
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            connection
                .execute(&row_sql(1, "unchanged", &columns), [])
                .unwrap();
            connection
                .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
                .unwrap();
        }
        let past = store.stored_record_change(&record_key(1), 100 + RECORD_CHANGE_WINDOW);
        assert_eq!(past.unwrap(), None);
        let inside = store.stored_record_change(&record_key(1), 100);
        let bounded = matches!(
            &inside,
            Err(StoreError::Unreadable { problem, .. }) if problem == "a column past its bound"
        );
        assert!(bounded, "{inside:?}");
    }

    /// The read of one row by its key takes a row past its window and a row of an earlier era,
    /// which answer no repeat, and keeps every other rule of the read: a key with no row is none,
    /// and a row that breaks a bound is unreadable (task 7a, L-A3). Breaks: the window or the era
    /// of the repeat lookup in this read.
    #[test]
    fn the_read_by_key_takes_any_window_and_any_era() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        written(&store, 1, "unchanged", &[]);
        let past = 100 + RECORD_CHANGE_WINDOW;
        assert_eq!(
            store.stored_record_change(&record_key(1), past).unwrap(),
            None
        );
        let row = store.record_change_of(&record_key(1)).unwrap().unwrap();
        assert_eq!(row.key(), record_key(1));
        assert!(
            matches!(
                row.result(),
                RecordResult::Settled {
                    settled: RecordSettled::Unchanged { .. },
                    ..
                }
            ),
            "{row:?}"
        );
        store.advance_record_change_era().unwrap();
        assert_eq!(
            store.stored_record_change(&record_key(1), 100).unwrap(),
            None
        );
        assert_eq!(store.record_change_of(&record_key(1)).unwrap(), Some(row));
        assert_eq!(store.record_change_of(&record_key(2)).unwrap(), None);

        // A row past a bound, in a ledger of its own, whose era is the current one.
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let id = command_of(key(3));
        insert_command(&store, &id, "activated", None);
        let mut columns = whole("unchanged");
        columns.push(("caller", format!("'{}'", "c".repeat(5000))));
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            connection
                .execute(&row_sql(3, "unchanged", &columns), [])
                .unwrap();
        }
        let broken = store.record_change_of(&record_key(3));
        assert!(
            matches!(
                &broken,
                Err(StoreError::Unreadable { problem, .. }) if problem == "a column past its bound"
            ),
            "{broken:?}"
        );
    }

    /// The probes and the read share one snapshot: a pending row that another connection settles
    /// between them, with a time past the window, reads as the pending row that the first probe
    /// saw, and a read after it finds none.
    #[test]
    fn the_probes_and_the_read_share_one_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let id = command_of(key(1));
        insert_command(&store, &id, "received", None);
        store
            .lock_for_tests()
            .execute(&row_sql(1, "pending", &whole("pending")), [])
            .unwrap();
        let other = rusqlite::Connection::open(dir.path().join(super::super::super::FILE)).unwrap();
        // The other connection settles the row, at a time long past its window.
        let mut settle = || {
            other
                .execute(
                    "UPDATE record_changes SET result = 'unknown', outcomes = NULL, serial = NULL,
                       status = 500, body = x'7b7d', settled_at = -100000 WHERE command = ?1",
                    [&id],
                )
                .unwrap();
        };
        let read = store
            .stored_record_change_between(&record_key(1), 100, &mut settle)
            .unwrap();
        assert!(
            matches!(
                read.as_ref().map(|row| row.result()),
                Some(RecordResult::Pending { .. })
            ),
            "{read:?}"
        );
        assert_eq!(
            store.stored_record_change(&record_key(1), 100).unwrap(),
            None
        );
    }

    /// A row whose command did not move with its settlement still reads, so the repair of the
    /// start finds it, and a pending row with its own place reads too.
    #[test]
    fn a_settled_row_whose_command_stayed_received_still_reads() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let id = command_of(key(1));
        insert_command(&store, &id, "received", None);
        let journal = "07".repeat(16);
        {
            let connection = store.lock_for_tests();
            connection
                .execute(&row_sql(1, "pending", &whole("pending")), [])
                .unwrap();
            connection
                .execute(
                    &format!("INSERT INTO journal_places VALUES (?1, x'{journal}', 3)"),
                    [&id],
                )
                .unwrap();
        }
        let read = store.stored_record_change(&record_key(1), 100).unwrap();
        let pending = matches!(
            read.as_ref().map(|row| row.result()),
            Some(RecordResult::Pending { .. })
        );
        assert!(pending, "{read:?}");
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "INSERT INTO journal_highest VALUES (x'{journal}', 3);
                 UPDATE record_changes SET result = 'applied', status = 200, body = x'7b7d',
                   settled_at = 100;"
            ))
            .unwrap();
        let read = store.stored_record_change(&record_key(1), 100).unwrap();
        let applied = matches!(
            read.as_ref().map(|row| row.result()),
            Some(RecordResult::Settled {
                settled: RecordSettled::Applied { .. },
                ..
            })
        );
        assert!(applied, "{read:?}");
    }

    /// A row whose era is past the current one of the ledger is unreadable to the read by key, as
    /// a row past the era that the ledger has had (review B4C-002). Break: a probe of the era that
    /// takes `era >= 1` alone.
    #[test]
    fn the_read_by_key_refuses_a_row_of_an_era_to_come() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let id = command_of(key(4));
        insert_command(&store, &id, "activated", None);
        let mut columns = whole("unchanged");
        columns.push(("era", String::from("2")));
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "DROP TRIGGER record_change_starts_in_its_era;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            connection
                .execute(&row_sql(4, "unchanged", &columns), [])
                .unwrap();
        }
        let read = store.record_change_of(&record_key(4));
        assert!(
            matches!(&read, Err(StoreError::Unreadable { problem, .. }) if problem.contains("era")),
            "{read:?}"
        );
    }

    /// A current era stored as TEXT, as REAL or as a BLOB is no era: SQLite would count an integer
    /// era of a row between 1 and it, so the read by key refuses the ledger, and the read of a
    /// repeat gives no row either (review B4C-001). Break: the era compared with no check of its
    /// type.
    #[test]
    fn a_current_era_of_another_type_gives_no_row() {
        for (label, value) in [("TEXT", "'1'"), ("REAL", "1.0"), ("BLOB", "x'01'")] {
            let dir = tempfile::tempdir().unwrap();
            let store = ControlStore::open(dir.path()).unwrap();
            written(&store, 1, "unchanged", &[]);
            {
                let connection = store.lock_for_tests();
                connection
                    .execute_batch(&format!(
                        "DROP TRIGGER record_change_era_starts_once;
                         DROP TRIGGER record_change_era_moves_up;
                         DROP TRIGGER record_change_era_stays;
                         DROP TABLE record_change_era;
                         CREATE TABLE record_change_era (id INTEGER PRIMARY KEY, era);
                         INSERT INTO record_change_era (id, era) VALUES (1, {value});"
                    ))
                    .unwrap();
            }
            let read = store.record_change_of(&record_key(1));
            assert!(
                matches!(
                    &read,
                    Err(StoreError::Unreadable {
                        table: "record_change_era",
                        ..
                    })
                ),
                "{label}: {read:?}"
            );
            let repeat = store.stored_record_change(&record_key(1), 100);
            assert!(!matches!(repeat, Ok(Some(_))), "{label}: {repeat:?}");
        }
    }
}
