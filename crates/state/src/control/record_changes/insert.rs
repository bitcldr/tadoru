//! The start of a row of `record_changes`, with its command and its zone (ADR-095, Decision 6).

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::{ChangeOrigin, CommandId, CommandState};

use super::super::{ControlStore, MAX_TEXT, hex, truncated};
use super::kinds::{
    AnswerBody, ProblemStatus, RecordChange, RecordKey, RecordOutcomes, RecordPlace, RecordRefusal,
    RecordResult, RecordSettled, RecordsVersion, answers_at, is_caller, is_precondition,
};
use super::stored::stored_between;
use crate::error::StoreError;

/// The request that every row of a record change holds, and the command that it records, of
/// origin `api` by the user `user` (ADR-095 Decision 1).
#[derive(Debug, Clone, Copy)]
pub struct RecordRequest<'a> {
    pub key: RecordKey,
    /// The caller id, which never changes (ADR-095 Decision 4).
    pub caller: &'a str,
    pub fingerprint: [u8; 32],
    /// The field lines of `If-Match` joined with `, `, where the request sent one.
    pub precondition: Option<&'a str>,
    /// The revision of the live snapshot that the change read, from 1.
    pub revision: u64,
    /// The zone whose journal the change writes, for `command_zones`.
    pub zone: &'a str,
    /// The audit name: the account name, or `uid:<n>` for a peer of the socket.
    pub user: &'a str,
    /// Whether the row counts against the quotas of its zone and of the server: not for a caller of
    /// the socket or an account with the role `admin`, which count against their own caller
    /// quotas alone (ADR-095 Decision 10). The row keeps it, whatever the role becomes.
    pub counts_shared_quotas: bool,
    pub summary: &'a str,
}

/// What a start writes a row with: pending before its append, or a result that writes no
/// journal. A pending change has a line that acts, and an unchanged one has none. A zone not held
/// and a refusal carry the problem of their command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordStart {
    Pending {
        place: RecordPlace,
        outcomes: RecordOutcomes,
    },
    Unchanged {
        outcomes: RecordOutcomes,
        version: RecordsVersion,
        body: AnswerBody,
    },
    NotHeld {
        problem: String,
        body: AnswerBody,
    },
    Refused {
        refusal: RecordRefusal,
        status: ProblemStatus,
        problem: String,
        body: AnswerBody,
    },
}

impl RecordStart {
    /// The result of the row that this starts at `now`, and the problem of its command, or why a
    /// row does not keep it: a pending change in which no line acts, or an unchanged one in which
    /// a line acts.
    pub(super) fn split(self, now: i64) -> Result<(RecordResult, Option<String>), &'static str> {
        let acts = |outcomes: &RecordOutcomes| outcomes.lines().iter().any(|line| line.acted);
        let settled = |body, settled| RecordResult::Settled {
            at: now,
            body,
            settled,
        };
        Ok(match self {
            Self::Pending { place, outcomes } => {
                if !acts(&outcomes) {
                    return Err("pending change in which no line acts");
                }
                (RecordResult::Pending { place, outcomes }, None)
            }
            Self::Unchanged {
                outcomes,
                version,
                body,
            } => {
                if acts(&outcomes) {
                    return Err("unchanged change in which a line acts");
                }
                (
                    settled(body, RecordSettled::Unchanged { outcomes, version }),
                    None,
                )
            }
            Self::NotHeld { problem, body } => {
                (settled(body, RecordSettled::NotHeld), Some(problem))
            }
            Self::Refused {
                refusal,
                status,
                problem,
                body,
            } => (
                settled(body, RecordSettled::Refused { refusal, status }),
                Some(problem),
            ),
        })
    }
}

/// How many command ids a start draws, the first and three more, before it gives up.
const DRAWS: usize = 4;

/// What [`ControlStore::start_record_change`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordStarted {
    /// The rows are written, under this command id.
    New(CommandId),
    /// The key has a row that answers now, in its window or pending, so nothing is written. The
    /// route answers it as a repeat.
    Held(Box<RecordChange>),
}

impl ControlStore {
    /// Start a record change with its command and its zone, in one SQL transaction, as `start`
    /// gives it for the command id that the transaction draws (ADR-095 Decision 6). So the body
    /// of a settled answer names its own command. It writes, in the order that the triggers of
    /// migration 10 ask, the row of `commands`, of origin `api` with no revision at the state that
    /// follows the start, its one row of `command_zones`, and the row of `record_changes`. A
    /// settled start finishes the command at `now`.
    ///
    /// The command id is `records:`, the hex of the key id, `:` and 16 random octets in hex
    /// (Decision 4). The summary, the user and the problem are cut to [`MAX_TEXT`] at a character
    /// boundary, as the excerpt is cut by its type. A caller, a precondition, a revision or a zone
    /// that a row does not keep is refused before the lock, and a start that a row does not keep is
    /// refused with nothing written.
    ///
    /// `start` runs while the store holds its lock and the write transaction, so it must be fast,
    /// and it must not call the store, which it would wait for for ever. It gives a value and
    /// cannot fail: the route builds the body of its answer from the id and what it decided
    /// before, which it bounds before the call.
    ///
    /// The row goes in at the current era (migration 11), with `counts_shared_quotas` of the
    /// request.
    ///
    /// A row of the key of the current era that answers at `now` ([`answers_at`]) writes nothing
    /// and comes back as [`RecordStarted::Held`], and `start` is not called. A pending row of an
    /// earlier era stays, and the start is [`StoreError::RecoveryOwed`], because the recovery of
    /// the next start settles it. A settled row of an earlier era answers no more, so it goes as
    /// a row past its window goes. A row whose era is not one that the ledger has had is
    /// [`StoreError::Unreadable`] while it would answer. A row of the key past its window goes
    /// in the same transaction, whether or not it reads, with its row of `commands` where it was
    /// `unchanged`, but for a row of `applied`, `failed` or `unknown` whose command stayed at
    /// `received`: the repair of the next start finds it by its key, so it stays, and the start is
    /// [`StoreError::RecoveryOwed`]. A refusal keeps its command as audit, and so does a zone not held. An id that
    /// `commands` holds is drawn again, three times at most, and then the start is
    /// [`StoreError::IdsTaken`].
    pub fn start_record_change(
        &self,
        request: &RecordRequest<'_>,
        now: i64,
        start: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        self.start_record_change_drawing(request, now, &mut rand::random, start)
    }

    /// [`ControlStore::start_record_change`] with the random octets of the command id from
    /// `draw`, so a test draws an id that is taken.
    fn start_record_change_drawing(
        &self,
        request: &RecordRequest<'_>,
        now: i64,
        draw: &mut dyn FnMut() -> [u8; 16],
        start: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        let refused = |problem: &str| StoreError::Refused {
            problem: format!("a change of records whose {problem} a row does not keep"),
        };
        if !is_caller(request.caller) {
            return Err(refused("caller"));
        }
        if request
            .precondition
            .is_some_and(|text| !is_precondition(text))
        {
            return Err(refused("If-Match"));
        }
        if request.zone.is_empty() {
            return Err(refused("zone"));
        }
        let revision = i64::try_from(request.revision)
            .ok()
            .filter(|revision| *revision >= 1)
            .ok_or_else(|| refused("revision"))?;
        let failed =
            |error: rusqlite::Error| StoreError::failed("starting a record change", &error);
        let mut connection = self.lock();
        // `BEGIN IMMEDIATE`, so a second start of the key waits for the first and reads its row.
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let key = request.key.octets();
        let era: i64 = transaction
            .query_row(
                "SELECT era FROM record_change_era WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(failed)?;
        let found = transaction
            .query_row(
                "SELECT settled_at, CASE WHEN typeof(era) = 'integer' THEN era END
                 FROM record_changes WHERE key_id = ?1",
                [key.as_slice()],
                |row| {
                    Ok((
                        row.get_ref(0)?.as_i64_or_null(),
                        row.get::<_, Option<i64>>(1)?,
                    ))
                },
            )
            .optional()
            .map_err(failed)?;
        if let Some((settled, of)) = found {
            let broken =
                |problem: &str| StoreError::unreadable("record_changes", hex(&key), problem);
            let settled = settled.map_err(|_| broken("a time of settlement that is no number"))?;
            // The era of the row, where it is an integer that the ledger has had. It is decided
            // after the window: a row that would answer with another is unreadable, and one past
            // its window goes whatever its era.
            let of = of.filter(|of| (1..=era).contains(of));
            match of {
                None if answers_at(settled, now) => {
                    return Err(broken("an era that the ledger has not had"));
                }
                Some(of) if of < era && settled.is_none() => {
                    return Err(StoreError::RecoveryOwed { key: hex(&key) });
                }
                _ => {}
            }
            if of == Some(era) && answers_at(settled, now) {
                let held = stored_between(&transaction, &request.key, now, &mut || {})?;
                let held = held.ok_or_else(|| broken("a row that answers and does not read"))?;
                return Ok(RecordStarted::Held(Box::new(held)));
            }
            // A row of `applied`, `failed` or `unknown` whose command stayed at `received` waits
            // for the repair of the next start, which finds it by its key, so it stays.
            let owed: bool = transaction
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM record_changes r JOIN commands c
                                     ON c.id = CASE WHEN octet_length(r.command) <= 73
                                                     AND octet_length(r.result) <= 9
                                                     AND r.result IN ('applied', 'failed', 'unknown')
                                                    THEN r.command END
                                     WHERE r.key_id = ?1 AND c.state = 'received')",
                    [key.as_slice()],
                    |row| row.get(0),
                )
                .map_err(failed)?;
            if owed {
                return Err(StoreError::RecoveryOwed { key: hex(&key) });
            }
            // The command of an `unchanged` row goes with it. It is read only where it is within
            // its bound, so no value of a damaged row past its window is read. A command past its
            // bound stays as audit.
            let command: Option<String> = transaction
                .query_row(
                    "SELECT CASE WHEN octet_length(result) <= 9 AND octet_length(command) <= 73
                                  AND result = 'unchanged'
                             THEN command END
                     FROM record_changes WHERE key_id = ?1",
                    [key.as_slice()],
                    |row| row.get(0),
                )
                .map_err(failed)?;
            transaction
                .execute(
                    "DELETE FROM record_changes WHERE key_id = ?1",
                    [key.as_slice()],
                )
                .map_err(failed)?;
            if let Some(command) = command {
                transaction
                    .execute("DELETE FROM commands WHERE id = ?1", [&command])
                    .map_err(failed)?;
            }
        }
        let mut free = None;
        for _ in 0..DRAWS {
            let id = request
                .key
                .command(draw())
                .ok_or_else(|| refused("command id"))?;
            let taken: Option<i64> = transaction
                .query_row(
                    "SELECT 1 FROM commands WHERE id = ?1",
                    [id.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failed)?;
            if taken.is_none() {
                free = Some(id);
                break;
            }
        }
        let id = free.ok_or(StoreError::IdsTaken { draws: DRAWS })?;
        let (result, problem) = start(&id).split(now).map_err(refused)?;
        let columns = Columns::of(&result)?;
        let state = match (&result, &problem) {
            (RecordResult::Pending { .. }, _) => CommandState::Received,
            (RecordResult::Settled { .. }, None) => CommandState::Activated,
            (RecordResult::Settled { .. }, Some(_)) => CommandState::Failed,
        };
        let origin = ChangeOrigin::Api {
            user: truncated(request.user, MAX_TEXT),
        };
        transaction
            .execute(
                "INSERT INTO commands
                   (id, origin, actor, summary, state, problem, received_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id.as_str(),
                    origin.label(),
                    origin.actor(),
                    truncated(request.summary, MAX_TEXT),
                    state.label(),
                    problem.map(|problem| truncated(&problem, MAX_TEXT)),
                    now,
                    columns.settled_at,
                ],
            )
            .map_err(failed)?;
        transaction
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, ?2)",
                params![id.as_str(), request.zone],
            )
            .map_err(failed)?;
        transaction
            .execute(
                "INSERT INTO record_changes
                   (key_id, command, caller, fingerprint, precondition, revision, result,
                    settled_at, journal, sequence, outcomes, serial, version, rule, list, line,
                    excerpt, status, body, counts_shared_quotas, era)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19, ?20, ?21)",
                params![
                    key.as_slice(),
                    id.as_str(),
                    request.caller,
                    request.fingerprint.as_slice(),
                    request.precondition,
                    revision,
                    columns.result,
                    columns.settled_at,
                    columns.journal,
                    columns.sequence,
                    columns.outcomes,
                    columns.serial,
                    columns.version,
                    columns.rule,
                    columns.list,
                    columns.line,
                    columns.excerpt,
                    columns.status,
                    columns.body,
                    request.counts_shared_quotas,
                    era,
                ],
            )
            .map_err(failed)?;
        transaction.commit().map_err(failed)?;
        Ok(RecordStarted::New(id))
    }
}

/// The columns of the result of a row, as the table holds them.
#[derive(Debug, Default)]
pub(super) struct Columns {
    pub(super) result: &'static str,
    pub(super) settled_at: Option<i64>,
    pub(super) journal: Option<Vec<u8>>,
    pub(super) sequence: Option<i64>,
    pub(super) outcomes: Option<Vec<u8>>,
    pub(super) serial: Option<u32>,
    pub(super) version: Option<Vec<u8>>,
    pub(super) rule: Option<String>,
    pub(super) list: Option<&'static str>,
    pub(super) line: Option<u16>,
    pub(super) excerpt: Option<String>,
    pub(super) status: Option<u16>,
    pub(super) body: Option<Vec<u8>>,
}

impl Columns {
    /// The columns of `result`.
    pub(super) fn of(result: &RecordResult) -> Result<Self, StoreError> {
        let mut columns = Columns::default();
        let place = |columns: &mut Columns, place: &RecordPlace| -> Result<(), StoreError> {
            let (journal, sequence) = place.place().row()?;
            (columns.journal, columns.sequence) = (Some(journal.to_vec()), Some(sequence));
            Ok(())
        };
        let count = |columns: &mut Columns, outcomes: &RecordOutcomes| {
            columns.outcomes = Some(outcomes.octets());
            columns.serial = Some(outcomes.serial());
        };
        let (at, body, settled) = match result {
            RecordResult::Pending {
                place: at,
                outcomes,
            } => {
                place(&mut columns, at)?;
                count(&mut columns, outcomes);
                columns.result = "pending";
                return Ok(columns);
            }
            RecordResult::Settled { at, body, settled } => (*at, body, settled),
        };
        columns.settled_at = Some(at);
        columns.status = Some(settled.status());
        columns.body = Some(body.as_bytes().to_vec());
        columns.result = match settled {
            RecordSettled::Applied {
                place: at,
                outcomes,
                version,
            } => {
                place(&mut columns, at)?;
                count(&mut columns, outcomes);
                columns.version = version.map(|version| version.octets().to_vec());
                "applied"
            }
            RecordSettled::Unchanged { outcomes, version } => {
                count(&mut columns, outcomes);
                columns.version = Some(version.octets().to_vec());
                "unchanged"
            }
            RecordSettled::NotHeld => "not_held",
            RecordSettled::Refused { refusal, .. } => {
                columns.rule = Some(refusal.rule().to_string());
                if let Some(line) = refusal.line() {
                    columns.list = Some(line.list().label());
                    columns.line = Some(line.index());
                    columns.excerpt = Some(line.excerpt().as_str().to_string());
                }
                "refused"
            }
            RecordSettled::Failed { place: at, .. } => {
                place(&mut columns, at)?;
                "failed"
            }
            RecordSettled::Unknown { place: at } => {
                place(&mut columns, at)?;
                "unknown"
            }
        };
        Ok(columns)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use rusqlite::OptionalExtension as _;
    use tadoru_core::CommandId;

    use super::super::super::{ControlStore, JournalPlace, MAX_TEXT};
    use super::super::kinds::{
        AnswerBody, Excerpt, MAX_EXCERPT, ProblemStatus, RECORD_CHANGE_WINDOW, RecordKey,
        RecordList, RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult,
        RecordSettled, RecordsVersion, RefusedLine,
    };
    use super::{RecordRequest, RecordStart, RecordStarted};
    use crate::error::StoreError;

    /// A request of the key of `octet`, with an `If-Match`.
    fn request(octet: u8) -> RecordRequest<'static> {
        RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "account-1",
            fingerprint: [0x11; 32],
            precondition: Some("\"5f0c\", \"77aa\""),
            revision: 4,
            zone: "example-test",
            user: "operator",
            summary: "zone records example-test: 1 add",
            counts_shared_quotas: true,
        }
    }

    /// The body of an answer that names its command, as the route builds it.
    fn body(id: &CommandId) -> AnswerBody {
        AnswerBody::new(format!("{{\"command\":\"{}\"}}", id.as_str()).into_bytes()).unwrap()
    }

    fn outcomes(acted: bool) -> RecordOutcomes {
        let line = |list, acted| RecordOutcome { list, acted };
        let lines = vec![
            line(RecordList::Add, false),
            line(RecordList::SetTtl, acted),
        ];
        RecordOutcomes::new(lines, 2026102101).unwrap()
    }

    fn pending() -> RecordStart {
        let place = JournalPlace {
            journal: [7; 16],
            sequence: 3,
        };
        RecordStart::Pending {
            place: RecordPlace::new(place).unwrap(),
            outcomes: outcomes(true),
        }
    }

    fn unchanged(id: &CommandId) -> RecordStart {
        RecordStart::Unchanged {
            outcomes: outcomes(false),
            version: RecordsVersion::new([5; 16]),
            body: body(id),
        }
    }

    fn not_held(id: &CommandId) -> RecordStart {
        RecordStart::NotHeld {
            problem: "no zone has the id example-test".into(),
            body: body(id),
        }
    }

    fn refused(id: &CommandId, excerpt: &str, problem: &str) -> RecordStart {
        let line = RefusedLine::new(RecordList::SetTtl, 999, Excerpt::new(excerpt).unwrap());
        RecordStart::Refused {
            refusal: RecordRefusal::new("lifetime-differs", line).unwrap(),
            status: ProblemStatus::new(422).unwrap(),
            problem: problem.into(),
            body: body(id),
        }
    }

    fn new_id(started: RecordStarted) -> CommandId {
        match started {
            RecordStarted::New(id) => id,
            RecordStarted::Held(row) => panic!("a row of the key is held: {row:?}"),
        }
    }

    /// The row of `commands` of `id`: its state, its problem, its revision, its actor, its
    /// summary, when it came and when it finished, and its zones.
    type CommandRow = (
        String,
        Option<String>,
        Option<i64>,
        Option<String>,
        String,
        i64,
        Option<i64>,
        String,
    );

    fn command_row(store: &ControlStore, id: &str) -> Option<CommandRow> {
        store
            .lock_for_tests()
            .query_row(
                "SELECT c.state, c.problem, c.revision, c.actor, c.summary, c.received_at,
                        c.finished_at, coalesce(group_concat(z.zone), '')
                 FROM commands c LEFT JOIN command_zones z ON z.command = c.id
                 WHERE c.id = ?1 GROUP BY c.id",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .unwrap()
    }

    /// How many rows each table of a change holds.
    fn counts(store: &ControlStore) -> [i64; 3] {
        ["commands", "command_zones", "record_changes"].map(|table| {
            store
                .lock_for_tests()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        })
    }

    /// Each start writes its command, its zone and its row in one transaction, past every
    /// trigger, and the row reads back as it was written. The state of the command follows the
    /// result, a settled row finishes as it settles, the id names the key, and the body of a
    /// settled answer names the command that the transaction drew.
    #[test]
    fn a_start_writes_its_command_its_zone_and_its_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        type Build = fn(&CommandId) -> RecordStart;
        let cases: [(u8, Build, &str, Option<&str>); 4] = [
            (1, |_| pending(), "received", None),
            (2, unchanged, "activated", None),
            (
                3,
                not_held,
                "failed",
                Some("no zone has the id example-test"),
            ),
            (
                4,
                |id| refused(id, "www. IN A 192.0.2.1", "another lifetime"),
                "failed",
                Some("another lifetime"),
            ),
        ];
        for (octet, build, state, problem) in cases {
            let request = request(octet);
            let mut built = None;
            let started = store.start_record_change(&request, 100, |id| {
                let start = build(id);
                built = Some(start.clone());
                start
            });
            let id = new_id(started.unwrap());
            let prefix = format!("records:{}:", format!("{octet:02x}").repeat(16));
            assert!(id.as_str().starts_with(&prefix), "{id:?}");
            assert_eq!(id.as_str().len(), 73);
            let finished = (state != "received").then_some(100);
            let row = (
                state.to_string(),
                problem.map(str::to_string),
                None,
                Some("operator".into()),
                request.summary.to_string(),
                100,
                finished,
                "example-test".into(),
            );
            assert_eq!(command_row(&store, id.as_str()), Some(row), "{state}");
            let read = store
                .stored_record_change(&request.key, 100)
                .unwrap()
                .unwrap();
            assert_eq!(read.command(), &id);
            assert_eq!(read.precondition(), request.precondition);
            assert_eq!(
                read.result(),
                &built.unwrap().split(100).unwrap().0,
                "{state}"
            );
            if let RecordResult::Settled { body: stored, .. } = read.result() {
                assert_eq!(stored, &body(&id), "{state}");
            }
        }
    }

    /// The problem, the summary and the user are cut at the last character boundary at or before
    /// [`MAX_TEXT`], so a character of two octets at the bound goes whole, and the excerpt is cut
    /// by its type. A request that a row does not keep, a pending change in which no line acts and
    /// an unchanged one in which a line acts are each refused, with nothing written.
    #[test]
    fn texts_are_cut_and_a_refused_start_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let long = |octet: &str| format!("{}é", octet.repeat(MAX_TEXT - 1));
        let (user, summary, problem) = (long("u"), long("s"), long("p"));
        let excerpt = format!("{}é", "a".repeat(MAX_EXCERPT - 1));
        let cut = RecordRequest {
            user: &user,
            summary: &summary,
            ..request(1)
        };
        let started = store.start_record_change(&cut, 100, |id| refused(id, &excerpt, &problem));
        let id = new_id(started.unwrap());
        let (_, problem, _, actor, summary, ..) = command_row(&store, id.as_str()).unwrap();
        assert_eq!(problem.unwrap(), "p".repeat(MAX_TEXT - 1));
        assert_eq!(actor.unwrap(), "u".repeat(MAX_TEXT - 1));
        assert_eq!(summary, "s".repeat(MAX_TEXT - 1));
        let read = store.stored_record_change(&cut.key, 100).unwrap().unwrap();
        let RecordResult::Settled {
            settled: RecordSettled::Refused { refusal, .. },
            ..
        } = read.result()
        else {
            panic!("{:?}", read.result())
        };
        let cut = refusal.line().unwrap().excerpt().as_str();
        assert_eq!(cut, "a".repeat(MAX_EXCERPT - 1));

        let before = counts(&store);
        let broken = [
            RecordRequest {
                caller: "",
                ..request(2)
            },
            RecordRequest {
                precondition: Some(" \"a\""),
                ..request(2)
            },
            RecordRequest {
                revision: 0,
                ..request(2)
            },
            RecordRequest {
                zone: "",
                ..request(2)
            },
        ];
        for request in broken {
            let refused = store.start_record_change(&request, 100, unchanged);
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }
        let in_effect = || RecordStart::Pending {
            place: RecordPlace::new(JournalPlace {
                journal: [7; 16],
                sequence: 3,
            })
            .unwrap(),
            outcomes: outcomes(false),
        };
        let acting = |id: &CommandId| RecordStart::Unchanged {
            outcomes: outcomes(true),
            version: RecordsVersion::new([5; 16]),
            body: body(id),
        };
        type Build<'a> = &'a dyn Fn(&CommandId) -> RecordStart;
        let starts: [Build<'_>; 2] = [&|_| in_effect(), &acting];
        for start in starts {
            let refused = store.start_record_change(&request(2), 100, start);
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }
        assert_eq!(counts(&store), before);
    }

    /// A row of the key that answers is held, the start writes nothing and builds no start. Past
    /// the window, the start replaces the row, with its command where it was `unchanged`, and a
    /// refusal and a zone not held keep their command as audit. A pending row has no end. The
    /// window has its end at the largest time that the ledger holds, and past it none. A row that
    /// does not read is unreadable while it answers, and replaced past its window, though its
    /// result is not even UTF-8.
    #[test]
    fn a_key_in_its_window_is_held_and_a_key_past_it_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let end = 100 + RECORD_CHANGE_WINDOW;
        type Build = fn(&CommandId) -> RecordStart;
        let builds: [(u8, Build, bool); 3] = [
            (1, unchanged, false),
            (2, |id| refused(id, "a line", "x"), true),
            (3, not_held, true),
        ];
        for (octet, build, kept) in builds {
            let request = request(octet);
            let first = new_id(store.start_record_change(&request, 100, build).unwrap());
            let before = counts(&store);
            let mut called = false;
            let held = store.start_record_change(&request, end - 1, |_| {
                called = true;
                pending()
            });
            assert!(
                matches!(&held, Ok(RecordStarted::Held(row)) if row.command() == &first),
                "{held:?}"
            );
            assert!(!called, "a held key builds no start");
            assert_eq!(counts(&store), before, "a held key writes nothing");
            let second = new_id(
                store
                    .start_record_change(&request, end, |_| pending())
                    .unwrap(),
            );
            assert_ne!(second, first);
            let row = store
                .stored_record_change(&request.key, end)
                .unwrap()
                .unwrap();
            assert_eq!(row.command(), &second);
            let audit = command_row(&store, first.as_str());
            assert_eq!(audit.is_some(), kept, "{audit:?}");
        }
        let pending_request = request(4);
        let first = new_id(
            store
                .start_record_change(&pending_request, 100, |_| pending())
                .unwrap(),
        );
        let later = 100 + 10 * RECORD_CHANGE_WINDOW;
        let held = store.start_record_change(&pending_request, later, unchanged);
        assert!(matches!(held, Ok(RecordStarted::Held(row)) if row.command() == &first));

        // At the end of the range of the time: a window that ends at the largest time is past
        // there, and one whose end passes it answers.
        for (octet, settled, answers) in [
            (5, i64::MAX - RECORD_CHANGE_WINDOW, false),
            (6, i64::MAX - RECORD_CHANGE_WINDOW + 1, true),
        ] {
            let request = request(octet);
            new_id(
                store
                    .start_record_change(&request, settled, unchanged)
                    .unwrap(),
            );
            let again = store.start_record_change(&request, i64::MAX, unchanged);
            assert_eq!(
                matches!(again, Ok(RecordStarted::Held(_))),
                answers,
                "{settled}"
            );
        }

        // A row that does not read: a status that its result does not have, and a result that is
        // not UTF-8.
        let broken = request(7);
        new_id(store.start_record_change(&broken, 100, unchanged).unwrap());
        let unreadable = request(8);
        new_id(
            store
                .start_record_change(&unreadable, 100, unchanged)
                .unwrap(),
        );
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON;
                 DROP TRIGGER record_change_settles_once;
                 UPDATE record_changes SET status = 201 WHERE key_id = x'{}';
                 UPDATE record_changes SET result = CAST(x'ff' AS TEXT) WHERE key_id = x'{}';",
                "07".repeat(16),
                "08".repeat(16),
            ))
            .unwrap();
        for request in [broken, unreadable] {
            let unread = store.start_record_change(&request, end - 1, |_| pending());
            assert!(
                matches!(unread, Err(StoreError::Unreadable { .. })),
                "{unread:?}"
            );
            let replaced = store.start_record_change(&request, end, |_| pending());
            assert!(
                matches!(replaced, Ok(RecordStarted::New(_))),
                "{replaced:?}"
            );
        }
    }

    /// An id that `commands` holds is drawn again in the same transaction, and the body of the
    /// answer names the id that the start drew last. Where every draw is taken, the start writes
    /// nothing.
    #[test]
    fn a_taken_command_id_is_drawn_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let take = |id: &CommandId| {
            store
                .lock_for_tests()
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES (?1, 'api', 'taken', 'activated', 1)",
                    [id.as_str()],
                )
                .unwrap()
        };
        let request = request(1);
        take(&request.key.command([0xaa; 16]).unwrap());
        let mut draws = [[0xaa; 16], [0xbb; 16]].into_iter();
        let mut draw = || draws.next().unwrap();
        let started = store.start_record_change_drawing(&request, 100, &mut draw, unchanged);
        let id = new_id(started.unwrap());
        let drawn = request.key.command([0xbb; 16]).unwrap();
        assert_eq!(id, drawn);
        let read = store
            .stored_record_change(&request.key, 100)
            .unwrap()
            .unwrap();
        let RecordResult::Settled { body: stored, .. } = read.result() else {
            panic!("{:?}", read.result())
        };
        assert_eq!(stored.as_bytes(), body(&drawn).as_bytes());

        let request = RecordRequest {
            key: RecordKey::new([2; 16]),
            ..request
        };
        take(&request.key.command([0xcc; 16]).unwrap());
        let before = counts(&store);
        let mut same = || [0xcc; 16];
        let refused = store.start_record_change_drawing(&request, 100, &mut same, unchanged);
        assert!(
            matches!(refused, Err(StoreError::IdsTaken { draws: 4 })),
            "{refused:?}"
        );
        assert_eq!(counts(&store), before);
    }

    /// Whether the busy handler of [`a_second_store_waits_for_the_first_and_holds_the_key`] ran,
    /// and whether it is to give up. One test sets them, alone.
    static BUSY_REACHED: AtomicBool = AtomicBool::new(false);
    static BUSY_GIVE_UP: AtomicBool = AtomicBool::new(false);

    /// A busy handler that says that the second store waits, and waits until it is told to give
    /// up, or for about ten seconds, so a test that waits for ever fails instead.
    fn busy(tries: i32) -> bool {
        BUSY_REACHED.store(true, Ordering::SeqCst);
        if BUSY_GIVE_UP.load(Ordering::SeqCst) || tries > 10_000 {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
        true
    }

    /// Every row of the three tables of a change, each column quoted, in a fixed order.
    fn rows(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut found = Vec::new();
        for query in [
            "SELECT quote(id) || quote(state) || quote(problem) || quote(summary) FROM commands
             ORDER BY id",
            "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
            "SELECT quote(key_id) || quote(command) || quote(result) || quote(body)
             FROM record_changes ORDER BY key_id",
        ] {
            let mut statement = connection.prepare(query).unwrap();
            found.extend(
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        found
    }

    /// Two stores on one file start one key. While the first holds its transaction, the second
    /// waits for it in its busy handler; once the first commits, the second finds its row and
    /// holds the key, and the rows are those of the first. Where the second gives up while the
    /// first still holds, it fails and writes nothing.
    #[test]
    fn a_second_store_waits_for_the_first_and_holds_the_key() {
        for give_up in [false, true] {
            BUSY_REACHED.store(false, Ordering::SeqCst);
            BUSY_GIVE_UP.store(false, Ordering::SeqCst);
            let dir = tempfile::tempdir().unwrap();
            let first = ControlStore::open(dir.path()).unwrap();
            let second = ControlStore::open(dir.path()).unwrap();
            second.lock_for_tests().busy_handler(Some(busy)).unwrap();
            let before = rows(&second);
            let (inside, waiting) = mpsc::channel();
            let (go, released) = mpsc::channel::<()>();
            let request = request(1);
            let (first, second) = (&first, &second);
            let (first_id, held) = std::thread::scope(|scope| {
                let writer = scope.spawn(move || {
                    first.start_record_change(&request, 100, |id| {
                        inside.send(()).unwrap();
                        released.recv().unwrap();
                        unchanged(id)
                    })
                });
                waiting.recv().unwrap();
                let reader =
                    scope.spawn(move || second.start_record_change(&request, 100, |_| pending()));
                while !BUSY_REACHED.load(Ordering::SeqCst) && !reader.is_finished() {
                    std::thread::yield_now();
                }
                let held = if give_up {
                    BUSY_GIVE_UP.store(true, Ordering::SeqCst);
                    let held = reader.join().unwrap();
                    go.send(()).unwrap();
                    held
                } else {
                    go.send(()).unwrap();
                    reader.join().unwrap()
                };
                (new_id(writer.join().unwrap().unwrap()), held)
            });
            let after = rows(second);
            assert!(before.is_empty());
            assert_eq!(after.len(), 3, "{after:?}");
            assert!(
                after.iter().all(|row| row.contains(first_id.as_str())),
                "{after:?}"
            );
            if give_up {
                assert!(matches!(held, Err(StoreError::Failed { .. })), "{held:?}");
            } else {
                let held_first =
                    matches!(&held, Ok(RecordStarted::Held(row)) if row.command() == &first_id);
                assert!(held_first, "{held:?}");
            }
        }
    }

    /// An expired row is replaced without a value of it being read but its key, its command where
    /// it is within its bound, and its result: under a connection that takes no value past 1,000
    /// octets, a row with a body of 5,000 is replaced, and its `unchanged` command goes. A row
    /// whose command passes its bound is replaced too, and that command stays as audit.
    #[test]
    fn an_expired_row_that_breaks_its_bounds_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let long_command = format!("records:{}:{}", "02".repeat(16), "a".repeat(60));
        let written = [
            (
                1,
                request(1)
                    .key
                    .command([0xab; 16])
                    .unwrap()
                    .as_str()
                    .to_string(),
                vec![b'b'; 5000],
            ),
            (2, long_command.clone(), b"{}".to_vec()),
        ];
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            for (octet, command, body) in &written {
                connection
                    .execute(
                        "INSERT INTO commands (id, origin, actor, summary, state, received_at,
                                               finished_at)
                         VALUES (?1, 'api', 'operator', 'old', 'activated', 1, 1)",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        "INSERT INTO command_zones VALUES (?1, 'example-test')",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        &format!(
                            "INSERT INTO record_changes (key_id, command, caller, fingerprint,
                               revision, result, settled_at, outcomes, serial, version, status,
                               body)
                             VALUES (x'{}', ?1, 'account-1', x'{}', 4, 'unchanged', 1, x'00', 1,
                                     x'{}', 200, ?2)",
                            format!("{octet:02x}").repeat(16),
                            "11".repeat(32),
                            "05".repeat(16)
                        ),
                        rusqlite::params![command, body],
                    )
                    .unwrap();
            }
            connection
                .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
                .unwrap();
        }
        let end = 1 + RECORD_CHANGE_WINDOW;
        for (octet, command, _) in &written {
            let replaced = store.start_record_change(&request(*octet), end, |_| pending());
            assert!(
                matches!(replaced, Ok(RecordStarted::New(_))),
                "{replaced:?}"
            );
            let kept = command_row(&store, command).is_some();
            assert_eq!(kept, *octet == 2, "{command}");
        }
    }
}
