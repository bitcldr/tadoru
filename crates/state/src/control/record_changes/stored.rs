//! The read of a row of `record_changes`.
//!
//! The ledger is the node's own file, but the read does not take its `CHECK`s on trust: it bounds
//! each column before it reads it, takes the exact columns that the result needs and no other, and
//! holds each value to its type. A row that breaks any of these is unreadable, never a guess.

use dns_proto::Serial;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension as _};
use tadoru_core::Revision;
use tadoru_core::{CommandId, UnixSeconds};

use super::super::{ControlStore, JournalPlace, hex};
use super::kinds::{
    AnswerBody, Excerpt, ProblemStatus, RecordChange, RecordCounts, RecordKey, RecordKind,
    RecordList, RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult,
    RecordSettled, RecordsVersion, RefusedLine, answers_at, is_caller, is_precondition,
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
        now: UnixSeconds,
    ) -> Result<Option<RecordChange>, StoreError> {
        let now = now.value();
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
    /// it. A repeat of a request never reads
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
    AND coalesce(octet_length(r.kind), 0) <= 6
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
    // damaged era would let a row of any era through.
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
                    status, body, kind, added, removed, in_effect, skipped
             FROM record_changes WHERE key_id = ?1",
            [id.as_slice()],
            |row| Ok(Raw::of(row, 18)),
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
    /// `kind`, then `added`, `removed`, `in_effect` and `skipped`.
    kind: Option<Value>,
    counts: [Option<Value>; 4],
}

impl Raw {
    /// The columns of the canonical read, at the indexes 0 to 17 of `row`, in the order of the
    /// statement of [`raw_record_change`], and `kind` and the four counts at the five indexes from
    /// `kind_at`.
    pub(super) fn of(row: &rusqlite::Row<'_>, kind_at: usize) -> Result<Self, &'static str> {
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
        let mut counts: [Option<Value>; 4] = Default::default();
        for (slot, index) in counts.iter_mut().zip(kind_at + 1..) {
            *slot = value(index)?;
        }
        let kind = value(kind_at)?;
        Ok(Self {
            command: text(0)?,
            caller: text(1)?,
            fingerprint,
            precondition,
            revision,
            result: text(5)?,
            rest,
            kind,
            counts,
        })
    }

    /// The row of `key` that the columns give, or why they do not read.
    pub(super) fn read(self, key: &RecordKey) -> Result<RecordChange, &'static str> {
        let shape = shape_of(&self.result).ok_or("a result that this build does not know")?;
        let kind = match &self.kind {
            Some(Value::Text(text)) => {
                RecordKind::from_label(text).ok_or("a kind that this build does not know")?
            }
            _ => return Err("a kind that is no text"),
        };
        // A merge keeps the four counts in place of the outcomes of its lines, where its result
        // has an effect (migration 23).
        let effect = matches!(self.result.as_str(), "pending" | "applied" | "unchanged");
        let counted_row = kind == RecordKind::Import && effect;
        for value in &self.counts {
            match (value, counted_row) {
                (Some(_), false) => return Err("a count that its row does not hold"),
                (None, true) => return Err("a merge without its counts"),
                _ => {}
            }
        }
        let shape: Vec<u8> = shape
            .bytes()
            .enumerate()
            .map(|(at, want)| match (at, kind) {
                // `outcomes`
                (3, RecordKind::Import) => b'n',
                _ => want,
            })
            .collect();
        for (value, want) in self.rest.iter().zip(shape) {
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
        let [added, removed, in_effect, skipped] = self.counts;
        let count = |value: Option<Value>| -> Result<u32, &'static str> {
            u32::try_from(integer(value)?).map_err(|_| "a count past its range")
        };
        let counts = match counted_row {
            true => Some(RecordCounts {
                added: count(added)?,
                removed: count(removed)?,
                in_effect: count(in_effect)?,
                skipped: count(skipped)?,
            }),
            false => None,
        };
        // An unchanged merge adds and removes nothing (migration 23).
        if self.result == "unchanged"
            && counts.is_some_and(|counts| counts.added > 0 || counts.removed > 0)
        {
            return Err("an unchanged merge that adds or removes");
        }
        let counted = |outcomes, serial| -> Result<RecordOutcomes, &'static str> {
            if let Some(counts) = counts {
                let serial =
                    u32::try_from(integer(serial)?).map_err(|_| "a serial past its range")?;
                return Ok(RecordOutcomes::counted(counts, Serial::new(serial)));
            }
            let lines = blob(outcomes)?
                .into_iter()
                .map(RecordOutcome::from_octet)
                .collect::<Option<Vec<_>>>()
                .ok_or("an outcome that no line has")?;
            let serial = u32::try_from(integer(serial)?).map_err(|_| "a serial past its range")?;
            RecordOutcomes::new(lines, Serial::new(serial)).ok_or("outcomes past their bound")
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
                            let list = text(Some(list))?;
                            let index = integer(Some(index))?;
                            let raw = text(Some(excerpt))?;
                            let excerpt = Excerpt::new(&raw).filter(|cut| cut.as_str() == raw);
                            let excerpt = excerpt.ok_or("an excerpt that a row does not keep")?;
                            // A line of a file is a line of a merge, and a line of a list one of a
                            // change (migration 23).
                            let line = match (list.as_str(), kind) {
                                ("file", RecordKind::Import) => RefusedLine::in_file(
                                    u32::try_from(index).map_err(|_| "a line past its range")?,
                                    excerpt,
                                ),
                                ("file", RecordKind::Change) => {
                                    return Err("a line of a file in a change of records");
                                }
                                (_, RecordKind::Import) => {
                                    return Err("a line of a list in a merge");
                                }
                                (list, RecordKind::Change) => {
                                    let list = RecordList::from_label(list)
                                        .ok_or("a list that this build does not know")?;
                                    let index = u16::try_from(index)
                                        .map_err(|_| "an index past its range")?;
                                    RefusedLine::new(list, index, excerpt)
                                }
                            };
                            Some(line.ok_or("an index past its range")?)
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
            revision: Revision::new(
                u64::try_from(self.revision)
                    .ok()
                    .filter(|revision| *revision >= 1)
                    .ok_or("a revision below 1")?,
            ),
            kind,
            result,
        })
    }
}

#[cfg(test)]
mod tests;
