//! The start of a row of `record_changes`, with its command and its zone (ADR-095, Decision 6).

use rusqlite::params;
use tadoru_core::{ChangeOrigin, CommandId, CommandState};

use super::super::{ControlStore, MAX_TEXT, truncated};
use super::kinds::{
    AnswerBody, ProblemStatus, RecordChange, RecordKey, RecordOutcomes, RecordPlace, RecordRefusal,
    RecordResult, RecordSettled, RecordsVersion, is_caller, is_precondition,
};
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
    /// A key that holds a row is refused by the trigger of the insert, with nothing written.
    pub fn start_record_change(
        &self,
        request: &RecordRequest<'_>,
        now: i64,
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
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let key = request.key.octets();
        let id = request
            .key
            .command(rand::random())
            .ok_or_else(|| refused("command id"))?;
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
                    excerpt, status, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19)",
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
    use rusqlite::OptionalExtension as _;
    use tadoru_core::CommandId;

    use super::super::super::{ControlStore, JournalPlace, MAX_TEXT};
    use super::super::kinds::{
        AnswerBody, Excerpt, MAX_EXCERPT, ProblemStatus, RecordKey, RecordList, RecordOutcome,
        RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled, RecordsVersion,
        RefusedLine,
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
}
