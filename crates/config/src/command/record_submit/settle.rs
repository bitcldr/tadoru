//! The results of a change of records that this process owes, the stop of a zone whose row and
//! journal disagree, and the one settlement helper (ADR-095 Decision 6, tasks 6b3b to 6b3d of
//! `07-zone-types.md`). The change that lands calls them from task 6b4 on.

use std::sync::Arc;

use tadoru_core::CommandId;

use super::super::record_answer;
use super::super::record_change::RecordSubmission;
use super::super::updates::{AppendStage, Before, Head, Served};
use super::ConfigManager;
use super::RecordChangeAnswer;
use super::{answer_of, repeat_of};

/// A result of a change of records of this process that the ledger does not hold yet: the key
/// and the command of its row, and what is owed. Only the steps of the change make one, from the
/// journal as it stood before the append ([`Before`]) or the change as it is served ([`Served`]),
/// so the head that the zone holds for it follows from what the journal holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) struct OwedResult {
    key: state::RecordKey,
    command: CommandId,
    kind: OwedKind,
}

/// What a result of this process owes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwedKind {
    /// An append that did not settle: its write or its sync failed at `stage`, so the frame at the
    /// place after `before` can be whole on the disk, short, or not there. A sync that failed
    /// never becomes `applied` (Decision 6).
    Append { before: Before, stage: AppendStage },
    /// A settlement `applied` of the change `served` that the ledger did not take. Where
    /// `witnessed`, the highest sequence of the journal took its place.
    Applied {
        served: Served,
        version: state::RecordsVersion,
        body: state::AnswerBody,
        witnessed: bool,
    },
    /// A settlement `failed` of an append that the journal refused, which the ledger did not
    /// take. Nothing was written, so the journal stands as `before`.
    Refused {
        before: Before,
        status: state::ProblemStatus,
        problem: String,
        body: state::AnswerBody,
    },
    /// A change served with no version known, so nothing is settled yet.
    Landed { served: Served },
}

impl OwedResult {
    /// An append of the row of `key` and `command`, at the place after `before`, that failed at
    /// `stage`.
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 owes it"))]
    pub(super) fn append(
        key: state::RecordKey,
        command: CommandId,
        before: Before,
        stage: AppendStage,
    ) -> Self {
        Self {
            key,
            command,
            kind: OwedKind::Append { before, stage },
        }
    }

    /// The change `served` of the row of `key` and `command`, whose version is not known.
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 owes it"))]
    pub(super) fn landed(key: state::RecordKey, command: CommandId, served: Served) -> Self {
        Self {
            key,
            command,
            kind: OwedKind::Landed { served },
        }
    }

    /// The command whose result is owed.
    pub(in crate::command) fn command(&self) -> &CommandId {
        &self.command
    }

    /// What is owed, in the words of the barrier.
    pub(in crate::command) fn what(&self) -> &'static str {
        match self.kind {
            OwedKind::Append { .. } => "whose append to the journal did not settle",
            OwedKind::Applied { .. } | OwedKind::Refused { .. } => {
                "whose settlement the ledger did not take"
            }
            OwedKind::Landed { .. } => "which the zone serves with no version known",
        }
    }

    /// The head that the zone holds while it owes the result. An append that did not settle holds
    /// it `Unsettled` at the journal before it. A settlement `applied` whose witness landed keeps
    /// the head at the change, as Decision 5, step 17 says, and one with no witness, like a change
    /// with no version, holds it `Unsettled` at the change. A refused append keeps the head before.
    fn held_head(&self) -> Head {
        match &self.kind {
            OwedKind::Append { before, .. } => Head::Unsettled {
                known: before.place(),
            },
            OwedKind::Applied {
                served,
                witnessed: true,
                ..
            } => served.head(),
            OwedKind::Applied { served, .. } | OwedKind::Landed { served } => Head::Unsettled {
                known: served.place(),
            },
            OwedKind::Refused { before, .. } => before.head(),
        }
    }
}

/// The answer of a result that is owed: `503` `unsettled` with its command.
#[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
pub(super) fn owed_answer(command: &CommandId) -> RecordChangeAnswer {
    RecordChangeAnswer::Again {
        status: 503,
        rule: Some("unsettled"),
        detail: format!(
            "the request {command} under this key owes its result, and its zone takes no change \
             until the result is settled"
        ),
        retry_after: None,
        command: Some(command.clone()),
    }
}

impl ConfigManager {
    /// Hold zone `id` as owing `owed`, with the head that it holds, so a generation holds the
    /// zone, and every writer of its journal meets the barrier. A zone has one entry at most,
    /// because every path that writes one passed the barrier first. Where one is there all the
    /// same, the first entry and the head stay, and the second is logged.
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
    pub(super) fn owe(&self, id: &zone::ZoneId, owed: OwedResult) {
        let mut held = self
            .owed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(first) = held.get(&Some(id.clone())) {
            tracing::error!(zone = %id, first = %first.command(), second = %owed.command(), "a zone that owes a result owes a second one, and keeps the first");
            return;
        }
        tracing::error!(zone = %id, command = %owed.command(), "a change of records owes its result, and its zone takes no change of its journal until it is settled");
        self.set_head(id, owed.held_head());
        held.insert(Some(id.clone()), super::super::Owed::Result(Box::new(owed)));
    }
}

impl ConfigManager {
    /// Stop zone `id` in this process for `reason`, as the start stops a zone whose journal does
    /// not read: it answers SERVFAIL, takes no change, and the health report names it, until the
    /// process ends. The zone goes to the query path stopped, through its hook. The other zones go
    /// on. Called under the lock of the applier, which holds every other publish back.
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
    pub(super) fn stop_zone(&self, id: &zone::ZoneId, reason: &str) {
        let reason: Arc<str> = Arc::from(reason);
        tracing::error!(zone = %id, %reason, "the zone is stopped");
        self.stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), Arc::clone(&reason));
        if let Some(Head::At { place, .. }) = self.head(id) {
            self.set_head(id, Head::Unsettled { known: place });
        }
        if let Some(live) = &self.live {
            let published = live.snapshot();
            live.publish_zones(
                Arc::new(published.zones.with_stopped(&[(id.clone(), reason)])),
                |zones| {
                    if let Some(commit) = &self.zones_commit {
                        commit(zones);
                    }
                },
            );
        }
    }
}

/// The detail of the stored answer of an append that the journal refused. It is fixed, so the
/// bytes that a repeat of the key gives name no file of the state root. The reason of the
/// journal goes into the problem of the command and the log.
const APPEND_REFUSED: &str = "the journal refused the change before it wrote anything";

/// What a settlement came to.
#[derive(Debug)]
pub(super) enum Settled {
    /// The row is settled as asked: now, before, or by a commit that answered with an error.
    Done(Box<state::RecordChange>),
    /// The ledger did not take the settlement, and the row is pending. The result is owed.
    Owed,
    /// The ledger and this process disagree, so the zone is stopped. The reason names the
    /// command.
    Invariant(String),
}

/// The row that a settlement is of: its key and its command, its zone, and the journal as it
/// stood before its append, which gives the place of its row and its revision.
pub(super) struct Settling<'a> {
    key: state::RecordKey,
    command: &'a CommandId,
    zone: &'a zone::ZoneId,
    before: Before,
}

impl<'a> Settling<'a> {
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
    pub(super) fn new(
        key: state::RecordKey,
        command: &'a CommandId,
        zone: &'a zone::ZoneId,
        before: Before,
    ) -> Self {
        Self {
            key,
            command,
            zone,
            before,
        }
    }
}

/// What a row settles to: `applied` with the change as it is served, or `failed` for an append
/// that the journal refused, which wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Settlement {
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 lands it"))]
    Applied {
        served: Served,
        version: state::RecordsVersion,
        body: state::AnswerBody,
    },
    Refused {
        status: state::ProblemStatus,
        problem: String,
        body: state::AnswerBody,
    },
}

impl Settlement {
    /// The settlement as the ledger takes it.
    fn of_ledger(&self) -> state::RecordSettlement {
        match self {
            Settlement::Applied { version, body, .. } => state::RecordSettlement::Applied {
                version: Some(*version),
                body: body.clone(),
            },
            Settlement::Refused {
                status,
                problem,
                body,
            } => state::RecordSettlement::Failed {
                status: *status,
                problem: problem.clone(),
                body: body.clone(),
            },
        }
    }
}

/// A fault that a test puts in the next settlement of its thread.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(super) enum Fault {
    /// The first settlement commits, and its call answers with an error.
    AfterCommit,
    /// The first settlement does not reach the ledger. The second does.
    FirstFails,
    /// Neither settlement reaches the ledger.
    BothFail,
}

#[cfg(test)]
thread_local! {
    pub(super) static FAULT: std::cell::Cell<Option<Fault>> = const { std::cell::Cell::new(None) };
    /// Set by a test to make the next witness of an owed `applied` fail.
    pub(super) static FAULT_WITNESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The error of a fault of a test.
#[cfg(test)]
fn fault_error() -> state::StoreError {
    state::StoreError::Failed {
        operation: "settling a record change",
        problem: String::from("a fault of a test"),
    }
}

/// The settlement of an append that the journal refused after the pending row, for the reason
/// `reason`: `failed`, with the stored `500` `append-refused`, "The journal took no change" (the
/// maintainer's decision on ADR-095 Decision 5, step 15). The detail of the answer is fixed. The
/// reason is the problem of the command.
#[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
pub(super) fn append_refused(
    command: &CommandId,
    reason: &str,
) -> Result<Settlement, RecordChangeAnswer> {
    let internal = |detail: &str| RecordChangeAnswer::Internal {
        rule: "internal",
        detail: detail.to_owned(),
    };
    let body = record_answer::problem_body("append-refused", 500, APPEND_REFUSED, command, None)
        .and_then(state::AnswerBody::new)
        .ok_or_else(|| internal("the answer of a refused append does not build"))?;
    let status = state::ProblemStatus::new(500)
        .ok_or_else(|| internal("500 is no status of a stored problem"))?;
    Ok(Settlement::Refused {
        status,
        problem: reason.to_owned(),
        body,
    })
}

/// The answer of a settlement of the row of `submission` and of `command`: the answer that the row
/// keeps, `503` `unsettled` with the command where the result is owed, and `500` `internal` where
/// the ledger and this process disagree.
#[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
pub(super) fn settled_answer(
    settled: Settled,
    submission: &RecordSubmission,
    command: &CommandId,
) -> RecordChangeAnswer {
    let change = submission.change();
    match settled {
        Settled::Done(row) => answer_of(
            repeat_of(Some(&*row), change.caller().as_str(), change.fingerprint()),
            false,
        )
        .unwrap_or_else(|| RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from("the settled row answers nothing"),
        }),
        Settled::Owed => owed_answer(command),
        Settled::Invariant(reason) => RecordChangeAnswer::Internal {
            rule: "internal",
            detail: reason,
        },
    }
}

/// What one call of the settlement of the ledger came to, where it says: done, or the ledger and
/// this process disagree, with what it holds. `None` for an error that does not say whether it
/// committed.
fn decided(
    settled: Result<state::SettledRecordChange, state::StoreError>,
) -> Option<Result<state::RecordChange, String>> {
    match settled {
        Ok(state::SettledRecordChange::Now(row) | state::SettledRecordChange::Already(row)) => {
            Some(Ok(row))
        }
        Ok(state::SettledRecordChange::Otherwise(row)) => {
            Some(Err(format!("the ledger holds it {}", settled_words(&row))))
        }
        Ok(state::SettledRecordChange::Gone) => Some(Err(String::from(
            "the ledger holds no row of it under its key",
        ))),
        Err(error @ state::StoreError::PlaceHeld { .. }) => Some(Err(error.to_string())),
        Err(_) => None,
    }
}

/// How the ledger holds `row`, in words: pending, or settled with its result and its status.
/// The body of the answer stays out, so a reason is short and names no bytes of an answer.
fn settled_words(row: &state::RecordChange) -> String {
    match row.result() {
        state::RecordResult::Pending { .. } => String::from("pending"),
        state::RecordResult::Settled { settled, .. } => {
            let result = match settled {
                state::RecordSettled::Applied { .. } => "applied",
                state::RecordSettled::Unchanged { .. } => "unchanged",
                state::RecordSettled::NotHeld => "not held",
                state::RecordSettled::Refused { .. } => "refused",
                state::RecordSettled::Failed { .. } => "failed",
                state::RecordSettled::Unknown { .. } => "unknown",
            };
            format!("settled as {result} ({})", settled.status())
        }
    }
}

/// The place that `row` names in a journal, where it names one.
fn row_place(row: &state::RecordChange) -> Option<state::JournalPlace> {
    match row.result() {
        state::RecordResult::Pending { place, .. }
        | state::RecordResult::Settled {
            settled:
                state::RecordSettled::Applied { place, .. }
                | state::RecordSettled::Failed { place, .. }
                | state::RecordSettled::Unknown { place },
            ..
        } => Some(place.place()),
        state::RecordResult::Settled { .. } => None,
    }
}

impl ConfigManager {
    /// Settle the row of `of` as `settlement`, the one way every result of this process settles.
    /// An `applied` names the change as it is served, which must be the change of the row: at the
    /// place after the journal before it, under its revision, and the head that the zone serves
    /// now. Any other is refused before the ledger is asked, and the zone stops. A row that
    /// settled now or before is done. A row settled otherwise, a key with no row of the command,
    /// and a place that another command holds mean that the ledger and this process disagree:
    /// the zone is stopped (the maintainer's decision on B6P-003). Any other error settles once
    /// more, which the store compares as it compares the first: done where the row holds the
    /// settlement, a disagreement where it holds another. A second error owes the result. For
    /// `applied`, the highest sequence of the journal is then written as its witness, as for an
    /// update. Called under the lock of the applier.
    #[cfg_attr(not(test), expect(dead_code, reason = "task 6b4 calls it"))]
    pub(super) fn settle(&self, of: &Settling<'_>, settlement: Settlement, now: i64) -> Settled {
        if let Settlement::Applied { served, .. } = &settlement
            && (served.revision() != of.before.revision()
                || Some(served.place()) != of.before.intended()
                || self.head(of.zone) != Some(served.head()))
        {
            return self.disagree(
                of,
                served.place(),
                "the change that the zone serves is not the change of its row",
            );
        }
        // The row binds the change too: an `applied` settles the row at the place that the row
        // names, so the row must name the place after the journal before it, under its revision.
        // A row that names no place of it disagrees. A read that fails owes the result.
        if let Settlement::Applied { served, .. } = &settlement {
            match self.control.stored_record_change(&of.key, now) {
                Ok(Some(row))
                    if row.command() == of.command
                        && (row.revision() != of.before.revision()
                            || row_place(&row) != of.before.intended()) =>
                {
                    return self.disagree(
                        of,
                        served.place(),
                        "the row of the change names another place or another revision",
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::error!(command = %of.command, zone = %of.zone, %error, "the row of a change of records does not read before its settlement");
                    return self.owe_settlement(of, settlement);
                }
            }
        }
        #[cfg(test)]
        let fault = FAULT.with(std::cell::Cell::take);
        let ledger = settlement.of_ledger();
        let call = |first: bool| {
            #[cfg(test)]
            match (fault, first) {
                (Some(Fault::FirstFails), true) | (Some(Fault::BothFail), _) => {
                    return Err(fault_error());
                }
                _ => {}
            }
            let settled = self
                .control
                .settle_record_change(&of.key, of.command, now, |_| ledger.clone());
            #[cfg(test)]
            if let (Some(Fault::AfterCommit), true, Ok(_)) = (fault, first, &settled) {
                return Err(fault_error());
            }
            let _ = first;
            settled
        };
        let Some(outcome) = decided(call(true)).or_else(|| decided(call(false))) else {
            return self.owe_settlement(of, settlement);
        };
        match outcome {
            Ok(row) => Settled::Done(Box::new(row)),
            Err(what) => {
                let known = match &settlement {
                    Settlement::Applied { served, .. } => served.place(),
                    Settlement::Refused { .. } => of.before.place(),
                };
                self.disagree(of, known, &what)
            }
        }
    }

    /// The settlement of `of` as owed: the witness of `applied`, then the entry.
    fn owe_settlement(&self, of: &Settling<'_>, settlement: Settlement) -> Settled {
        tracing::error!(command = %of.command, zone = %of.zone, "the ledger did not take the settlement of a change of records");
        let kind = match settlement {
            Settlement::Applied {
                served,
                version,
                body,
            } => {
                #[cfg(test)]
                let witness = match FAULT_WITNESS.with(|fault| fault.replace(false)) {
                    true => Err(fault_error()),
                    false => self.control.record_highest(served.place()),
                };
                #[cfg(not(test))]
                let witness = self.control.record_highest(served.place());
                if let Err(error) = &witness {
                    tracing::error!(command = %of.command, zone = %of.zone, %error, "the ledger did not take the witness of a change of records either");
                }
                OwedKind::Applied {
                    served,
                    version,
                    body,
                    witnessed: witness.is_ok(),
                }
            }
            Settlement::Refused {
                status,
                problem,
                body,
            } => OwedKind::Refused {
                before: of.before,
                status,
                problem,
                body,
            },
        };
        self.owe(
            of.zone,
            OwedResult {
                key: of.key,
                command: of.command.clone(),
                kind,
            },
        );
        Settled::Owed
    }

    /// The ledger and this process disagree on the row of `of`, as `what` says: stop its zone,
    /// with its head `Unsettled` at `known`. The reason names only what works now: until the
    /// start checks the rows against the journals (task 8a), the next start reads the zone again.
    fn disagree(&self, of: &Settling<'_>, known: state::JournalPlace, what: &str) -> Settled {
        let (command, zone) = (of.command, of.zone);
        let reason = format!(
            "the ledger and this process disagree on the change of records {command}: {what}. \
             The zone answers SERVFAIL and takes no change until the server stops, and the next \
             start reads the zone again"
        );
        tracing::error!(%command, %zone, %what, "a change of records and the ledger disagree");
        self.set_head(zone, Head::Unsettled { known });
        self.stop_zone(zone, &reason);
        Settled::Invariant(reason)
    }
}

/// A zone with a pending change of records whose change the test lands for real: appended,
/// published and served, as the change that lands does it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fixture {
    use std::sync::Arc;

    use super::super::super::record_change::RecordSubmission;
    use super::super::tests::{first_journal, pending_at, start, submission};
    use super::*;
    use crate::command::updates::tests::{add_room_zone, serving_with};
    use crate::command::updates::{Bound, Writing, ZoneState};

    /// The zones that the hook of the query path took, in order.
    pub(super) type Taken = Arc<std::sync::Mutex<Vec<Arc<zone::Zones>>>>;

    /// A zone served at its journal after one update, with a pending row of the key `k1` at the
    /// next place of that journal, the journal before it, and the zones that the hook of the query
    /// path took. With `other`, the server holds `other.test` too.
    pub(super) struct Pending {
        pub(super) _dir: tempfile::TempDir,
        pub(super) manager: ConfigManager,
        pub(super) live: Arc<crate::live::Live>,
        pub(super) taken: Taken,
        pub(super) sent: RecordSubmission,
        pub(super) command: CommandId,
        pub(super) journal: [u8; 16],
        pub(super) revision: u64,
        pub(super) before: Before,
        pub(super) id: zone::ZoneId,
    }

    pub(super) fn pending_row(other: bool) -> Pending {
        let taken: Taken = Arc::default();
        let hook = Arc::clone(&taken);
        let (dir, manager, live) = serving_with(|manager| {
            manager.with_zones_commit(Box::new(move |zones: &Arc<zone::Zones>| {
                hook.lock().unwrap().push(Arc::clone(zones));
            }))
        });
        if other {
            add_room_zone(&manager);
        }
        let (journal, revision) = first_journal(&manager);
        let sent = submission("example-test", "k1", None, "op");
        let state::RecordStarted::New(command) =
            start(&manager, &sent, 110, |_| pending_at(journal))
        else {
            panic!("a new row");
        };
        let id = zone::ZoneId::new("example-test").unwrap();
        let before = open_of(&manager, &id, revision).before(revision);
        assert_eq!(before.intended().map(|place| place.sequence), Some(2));
        Pending {
            _dir: dir,
            manager,
            live,
            taken,
            sent,
            command,
            journal,
            revision,
            before,
            id,
        }
    }

    /// The journal of zone `id`, open as the change that lands opens it.
    fn open_of(
        manager: &ConfigManager,
        id: &zone::ZoneId,
        revision: u64,
    ) -> crate::command::updates::OpenJournal {
        match manager.bound_reading(id, revision, &std::cell::Cell::new(false)) {
            Ok(Bound::Journal(open)) => open,
            Ok(Bound::None) => panic!("no journal"),
            Err(error) => panic!("{error}"),
        }
    }

    impl Pending {
        pub(super) fn open(&self) -> crate::command::updates::OpenJournal {
            open_of(&self.manager, &self.id, self.revision)
        }

        /// The change of the row, planned, appended at its place, published and served, as the
        /// change that lands does it.
        pub(super) fn land(&self) -> Served {
            let applying = self.manager.hold_applying().unwrap();
            let published = self.live.snapshot();
            let zone = published
                .zones
                .iter()
                .find(|zone| zone.id() == &self.id)
                .unwrap();
            let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(115);
            let ttl = dns_proto::Ttl::new(3600).unwrap();
            let Ok(zone::Edited::Applied { applied, .. }) = zone.edit(
                self.sent.change().edit(),
                zone::SerialScheme::Increment,
                ttl,
                at,
            ) else {
                panic!("the change acts");
            };
            let held = self
                .manager
                .held_replays(&applying, Writing::RecordChange, &self.id)
                .unwrap();
            let (carried, None) = self
                .manager
                .room_after(&self.id, (zone, &applied.zone), &applied.change, &published)
                .unwrap()
            else {
                panic!("room");
            };
            let zones = self
                .manager
                .set_with(&published, held, applied.zone.clone())
                .unwrap();
            let mut open = self.open();
            let digest = crate::command::updates::command_digest(&self.command);
            let serials = (zone.soa().serial, applied.zone.soa().serial);
            let (place, history) = open
                .append_change_at(
                    self.before.intended().unwrap(),
                    digest,
                    serials,
                    115,
                    &applied.change,
                )
                .unwrap();
            let served = self.manager.serve_append(
                &self.live,
                &self.id,
                zones,
                (&open, self.revision),
                (place, history),
                carried,
            );
            assert!(self.serves("h0.example.test."));
            served
        }

        pub(super) fn serves(&self, owner: &str) -> bool {
            let name = dns_proto::Name::from_text(owner).unwrap();
            self.live
                .load()
                .zones
                .iter()
                .any(|zone| zone.holds().any(|record| record.name == name))
        }

        pub(super) fn owed(&self) -> Option<super::super::super::Owed> {
            self.manager
                .owed
                .lock()
                .unwrap()
                .get(&Some(self.id.clone()))
                .cloned()
        }

        pub(super) fn state(&self, id: &zone::ZoneId) -> Option<(ZoneState, String)> {
            self.manager
                .zone_states(&self.live.snapshot())
                .into_iter()
                .find(|(zone, _, _)| zone == id)
                .map(|(_, state, reason)| (state, reason.to_string()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod owed_tests {
    use super::fixture::pending_row;
    use super::*;
    use crate::command::updates::tests::{add, command as update};

    /// An append that did not settle holds the head `Unsettled` at the journal before it, and a
    /// change served with no version known at the change. The barrier names the command and the
    /// kind, and meets a client update. A second result owed for the zone keeps the first and its
    /// head.
    #[test]
    fn an_owed_append_and_a_landed_change_hold_the_zone() {
        for kind in ["append", "landed"] {
            let row = pending_row(false);
            let (owed, known) = match kind {
                "append" => (
                    OwedResult::append(
                        row.sent.key(),
                        row.command.clone(),
                        row.before,
                        AppendStage::Sync,
                    ),
                    row.before.place(),
                ),
                _ => {
                    let served = row.land();
                    (
                        OwedResult::landed(row.sent.key(), row.command.clone(), served),
                        served.place(),
                    )
                }
            };
            row.manager.owe(&row.id, owed.clone());
            let (command, reason) = row.manager.owed_barrier(&row.id).unwrap();
            assert_eq!(command, row.command);
            let words = match kind {
                "append" => "whose append to the journal did not settle",
                _ => "which the zone serves with no version known",
            };
            assert_eq!(
                reason,
                format!(
                    "zone example-test owes the result of the change of records {}, {words}, so \
                     the zone takes no change of its journal until the recovery of a later build \
                     settles it",
                    row.command
                )
            );
            let held = Some(Head::Unsettled { known });
            assert_eq!(row.manager.head(&row.id), held);
            let refusal = row
                .manager
                .submit_update(update("u2", add("b", 2)), 300)
                .expect_err("the zone owes a result");
            assert!(refusal.to_string().contains("owes the result"), "{refusal}");
            // A second entry is logged, and the first stays with its head.
            row.manager.owe(
                &row.id,
                OwedResult::append(
                    row.sent.key(),
                    row.command.clone(),
                    row.before,
                    AppendStage::Write,
                ),
            );
            assert_eq!(
                row.owed(),
                Some(super::super::super::Owed::Result(Box::new(owed)))
            );
            assert_eq!(row.manager.head(&row.id), held);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod stop_tests {
    use super::fixture::pending_row;
    use super::*;
    use crate::command::updates::ZoneState;
    use crate::command::updates::tests::{add, command as update, other_command};

    /// A stopped zone goes to the query path through its hook stopped, with no records, so it
    /// answers SERVFAIL, the health report names it with its reason, and it takes no update. The
    /// other zone keeps its records, is not named, and takes an update.
    #[test]
    fn a_stop_holds_back_its_zone_alone() {
        let row = pending_row(true);
        row.taken.lock().unwrap().clear();
        {
            let _held = row.manager.hold_applying().unwrap();
            row.manager.stop_zone(&row.id, "a reason of the test");
        }
        let other = zone::ZoneId::new("other-test").unwrap();
        let taken = row
            .taken
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("the hook took the zones");
        let of = |id: &zone::ZoneId| taken.iter().find(|zone| zone.id() == id).unwrap().clone();
        let stopped = of(&row.id);
        assert_eq!(stopped.stopped(), Some("a reason of the test"));
        assert_eq!(stopped.records(), 0);
        let served = of(&other);
        assert!(served.stopped().is_none() && served.records() > 0);
        assert_eq!(
            row.state(&row.id),
            Some((ZoneState::Stopped, String::from("a reason of the test")))
        );
        assert!(row.state(&other).is_none());
        assert!(matches!(
            row.manager.head(&row.id),
            Some(Head::Unsettled { known }) if known == row.before.place()
        ));
        row.manager
            .submit_update(other_command("o2", 8), 300)
            .unwrap();
        let refusal = row
            .manager
            .submit_update(update("u2", add("b", 2)), 310)
            .expect_err("the zone is stopped");
        assert!(refusal.to_string().contains("stopped"), "{refusal}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::tests::{kept_at, stored, submission};
    use super::fixture::{Pending, pending_row};
    use super::*;
    use crate::command::updates::ZoneState;
    use crate::command::updates::tests::{add, command as update};

    impl Pending {
        fn of(&self) -> Settling<'_> {
            self.of_command(&self.command)
        }

        fn of_command<'a>(&'a self, command: &'a CommandId) -> Settling<'a> {
            Settling::new(self.sent.key(), command, &self.id, self.before)
        }

        /// `applied` of the change `served`, with a version.
        fn applied(&self, served: Served) -> Settlement {
            Settlement::Applied {
                served,
                version: state::RecordsVersion::new([5; 16]),
                body: state::AnswerBody::new(
                    format!("{{\"command\":\"{}\"}}", self.command).into_bytes(),
                )
                .unwrap(),
            }
        }

        /// The settlement of an append that the journal refused for `reason`.
        fn refused(&self, reason: &str) -> Settlement {
            append_refused(&self.command, reason).unwrap()
        }

        fn settle(
            &self,
            of: &Settling<'_>,
            fault: Option<Fault>,
            settlement: Settlement,
        ) -> Settled {
            let _held = self.manager.hold_applying().unwrap();
            FAULT.with(|cell| cell.set(fault));
            self.manager.settle(of, settlement, 120)
        }

        fn row(&self) -> state::RecordChange {
            self.manager
                .control
                .stored_record_change(&self.sent.key(), 130)
                .unwrap()
                .unwrap()
        }
    }

    /// The stop reason of the command `command` for `what`, as an operator reads it.
    fn stop_reason(command: &CommandId, what: &str) -> String {
        format!(
            "the ledger and this process disagree on the change of records {command}: {what}. The \
             zone answers SERVFAIL and takes no change until the server stops, and the next start \
             reads the zone again"
        )
    }

    /// A settlement that lands is done, with the answer that the row keeps: for `applied`, with
    /// its place and its witness, and the head at the change; for a refused append, the stored
    /// `500` with its fixed detail, and the reason in the problem of the command. A second
    /// settlement of the same finds it there already, and answers the same bytes.
    #[test]
    fn a_settlement_lands_now_and_again() {
        for refused in [false, true] {
            let row = pending_row(false);
            let (settlement, head) = match refused {
                false => {
                    let served = row.land();
                    (row.applied(served), served.head())
                }
                true => (row.refused("the journal refused it"), row.before.head()),
            };
            let first = row.settle(&row.of(), None, settlement.clone());
            assert!(matches!(first, Settled::Done(_)), "{first:?}");
            let first = stored(settled_answer(first, &row.sent, &row.command));
            let again = row.settle(&row.of(), None, settlement.clone());
            assert!(matches!(again, Settled::Done(_)), "{again:?}");
            assert_eq!(
                stored(settled_answer(again, &row.sent, &row.command)),
                first
            );
            assert!(row.owed().is_none());
            assert_eq!(row.manager.head(&row.id), Some(head));
            match refused {
                false => {
                    assert_eq!((first.status, first.etag.is_some()), (200, true));
                    assert_eq!(
                        row.manager.control.places_of(&row.command).unwrap(),
                        [row.before.intended().unwrap()]
                    );
                    assert_eq!(
                        row.manager.control.highest_sequence(row.journal).unwrap(),
                        Some(2)
                    );
                }
                true => {
                    assert_eq!(first.status, 500);
                    let body = String::from_utf8(first.body).unwrap();
                    assert!(
                        body.contains("\"title\":\"The journal took no change\"")
                            && body.contains(
                                "\"detail\":\"the journal refused the change before it wrote \
                                 anything\""
                            ),
                        "{body}"
                    );
                    let command = row.manager.control.get(&row.command).unwrap().unwrap();
                    assert!(
                        command
                            .problem
                            .is_some_and(|problem| problem.contains("the journal refused it")),
                        "the reason is the problem of the command"
                    );
                }
            }
        }
    }

    /// An error that comes after the settlement committed answers the row as the ledger keeps
    /// it, and so does a first settlement that did not reach the ledger where the second does.
    #[test]
    fn a_second_settlement_answers_the_row() {
        for fault in [Fault::AfterCommit, Fault::FirstFails] {
            for refused in [false, true] {
                let row = pending_row(false);
                let settlement = match refused {
                    false => row.applied(row.land()),
                    true => row.refused("the journal refused it"),
                };
                let settled = row.settle(&row.of(), Some(fault), settlement);
                assert!(
                    matches!(settled, Settled::Done(_)),
                    "{fault:?}: {settled:?}"
                );
                let answered = stored(settled_answer(settled, &row.sent, &row.command));
                assert_eq!(answered.status, if refused { 500 } else { 200 });
                assert!(row.owed().is_none(), "{fault:?}");
                assert!(row.state(&row.id).is_none(), "{fault:?}");
            }
        }
    }

    /// A settlement that the ledger does not take twice is owed, and the row stays pending. An
    /// `applied` whose witness lands keeps the head at the change, as Decision 5, step 17 says,
    /// and one whose witness fails too holds the head `Unsettled` at the change. A refused append
    /// keeps the head before it, and writes no witness. Each meets a client update at the
    /// barrier.
    #[test]
    fn a_settlement_that_does_not_land_is_owed() {
        for case in ["witnessed", "unwitnessed", "refused"] {
            let row = pending_row(false);
            let witness = row.manager.control.highest_sequence(row.journal).unwrap();
            let (settlement, head, kept) = match case {
                "refused" => (
                    row.refused("the journal refused it"),
                    row.before.head(),
                    witness,
                ),
                "witnessed" => {
                    let served = row.land();
                    (row.applied(served), served.head(), Some(2))
                }
                _ => {
                    let served = row.land();
                    (
                        row.applied(served),
                        Head::Unsettled {
                            known: served.place(),
                        },
                        witness,
                    )
                }
            };
            FAULT_WITNESS.with(|fault| fault.set(case == "unwitnessed"));
            let settled = row.settle(&row.of(), Some(Fault::BothFail), settlement);
            assert!(matches!(settled, Settled::Owed), "{case}: {settled:?}");
            assert_eq!(
                settled_answer(settled, &row.sent, &row.command),
                owed_answer(&row.command)
            );
            assert!(matches!(
                row.row().result(),
                state::RecordResult::Pending { .. }
            ));
            assert_eq!(row.manager.head(&row.id), Some(head), "{case}");
            assert_eq!(
                row.manager.control.highest_sequence(row.journal).unwrap(),
                kept,
                "{case}"
            );
            let (_, reason) = row.manager.owed_barrier(&row.id).unwrap();
            assert!(
                reason.contains("whose settlement the ledger did not take"),
                "{reason}"
            );
            let refusal = row
                .manager
                .submit_update(update("u2", add("b", 2)), 300)
                .expect_err("the zone owes a result");
            assert!(refusal.to_string().contains("owes the result"), "{refusal}");
        }
    }

    /// A row that the ledger settled otherwise, a key with no row of the command, and a place that
    /// another command holds each stop the zone, at the first settlement and at the second: its
    /// head is `Unsettled` at the place of its journal, the health report gives the reason, which
    /// names no command of tadoru, nothing is owed, and the row is as it was. At the second, a row
    /// of the same status and body with another problem of its command disagrees too.
    #[test]
    fn a_row_that_disagrees_stops_the_zone() {
        for case in [
            "otherwise",
            "gone",
            "held",
            "second-otherwise",
            "second-gone",
            "otherwise-applied",
        ] {
            let row = pending_row(false);
            let other = row.sent.key().command([9; 16]).unwrap();
            let command = match case {
                "gone" | "second-gone" => &other,
                _ => &row.command,
            };
            let (settlement, fault, known) = match case {
                "otherwise" => {
                    let refused = row.refused("first").of_ledger();
                    row.manager
                        .control
                        .settle_record_change(&row.sent.key(), &row.command, 115, |_| refused)
                        .unwrap();
                    let served = row.land();
                    (row.applied(served), None, served.place())
                }
                "held" => {
                    let served = row.land();
                    let holder = submission("example-test", "kept", None, "op")
                        .key()
                        .command([8; 16])
                        .unwrap();
                    kept_at(&row.manager, &holder, "example-test", (row.journal, 2));
                    (row.applied(served), None, served.place())
                }
                "second-otherwise" => {
                    let kept = row.refused("another reason").of_ledger();
                    row.manager
                        .control
                        .settle_record_change(&row.sent.key(), &row.command, 115, |_| kept)
                        .unwrap();
                    (
                        row.refused("this reason"),
                        Some(Fault::FirstFails),
                        row.before.place(),
                    )
                }
                "second-gone" => {
                    let served = row.land();
                    (row.applied(served), Some(Fault::FirstFails), served.place())
                }
                "otherwise-applied" => {
                    let served = row.land();
                    let applied = row.applied(served).of_ledger();
                    row.manager
                        .control
                        .settle_record_change(&row.sent.key(), &row.command, 115, |_| applied)
                        .unwrap();
                    (
                        row.refused("the journal refused it"),
                        None,
                        row.before.place(),
                    )
                }
                _ => {
                    let served = row.land();
                    (row.applied(served), None, served.place())
                }
            };
            let before = row.row();
            let settled = row.settle(&row.of_command(command), fault, settlement);
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            let what = reason
                .strip_prefix(&format!(
                    "the ledger and this process disagree on the change of records {command}: "
                ))
                .and_then(|rest| rest.split_once(". The zone answers"))
                .map(|(what, _)| what.to_owned())
                .expect("the reason of a stop");
            assert_eq!(*reason, stop_reason(command, &what), "{case}");
            let expected = match case {
                "otherwise" | "second-otherwise" => "the ledger holds it settled as failed (500)",
                "otherwise-applied" => "the ledger holds it settled as applied (200)",
                "held" => "",
                _ => "the ledger holds no row of it under its key",
            };
            if !expected.is_empty() {
                assert_eq!(what, expected, "{case}");
            }
            assert!(!reason.contains("tadoru zone"), "{case}: {reason}");
            assert!(matches!(
                settled_answer(settled, &row.sent, command),
                RecordChangeAnswer::Internal {
                    rule: "internal",
                    ..
                }
            ));
            assert_eq!(
                row.manager.head(&row.id),
                Some(Head::Unsettled { known }),
                "{case}"
            );
            let (state, health) = row.state(&row.id).expect("named");
            assert_eq!(state, ZoneState::Stopped, "{case}");
            assert_eq!(health, stop_reason(command, &what), "{case}");
            assert!(row.owed().is_none(), "{case}");
            assert_eq!(row.row(), before, "{case}");
        }
    }

    /// An `applied` must name the change of its row as the zone serves it: a row whose journal
    /// before its append names another place or another revision, a change with another digest,
    /// and a change that no publish served are each refused before the ledger is asked, and the
    /// zone stops. The row stays pending.
    #[test]
    fn an_applied_that_is_not_the_change_of_its_row_is_refused() {
        for case in ["place", "revision", "history", "unpublished"] {
            let row = pending_row(false);
            let stale = row.open().before(row.revision + 1);
            let (served, before) = match case {
                "unpublished" => {
                    let Head::At {
                        history,
                        header_base,
                        ..
                    } = row.before.head()
                    else {
                        panic!("a head at the journal");
                    };
                    let forged = Served::forged(Head::At {
                        place: row.before.intended().unwrap(),
                        history,
                        revision: row.revision,
                        header_base,
                    });
                    (forged, row.before)
                }
                "history" => {
                    let Head::At {
                        place,
                        revision,
                        header_base,
                        ..
                    } = row.land().head()
                    else {
                        panic!("a head at the journal");
                    };
                    let forged = Served::forged(Head::At {
                        place,
                        history: [9; 32],
                        revision,
                        header_base,
                    });
                    (forged, row.before)
                }
                // The journal after the change, whose next place is past the change.
                "place" => {
                    let served = row.land();
                    (served, row.open().before(row.revision))
                }
                // The journal before the change under another revision.
                _ => (row.land(), stale),
            };
            let of = Settling::new(row.sent.key(), &row.command, &row.id, before);
            let settled = row.settle(&of, None, row.applied(served));
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            assert_eq!(
                *reason,
                stop_reason(
                    &row.command,
                    "the change that the zone serves is not the change of its row"
                ),
                "{case}"
            );
            assert!(matches!(
                row.row().result(),
                state::RecordResult::Pending { .. }
            ));
            assert_eq!(
                row.state(&row.id).map(|(state, _)| state),
                Some(ZoneState::Stopped)
            );
        }
    }

    /// An `applied` must name the change of its pending row too: a row that names another place,
    /// or another revision, than the journal before the append is refused before the ledger is
    /// asked, and the zone stops. The row stays as it was.
    #[test]
    fn an_applied_is_bound_to_its_row() {
        for case in ["place", "revision"] {
            let row = pending_row(false);
            let change = match case {
                "place" => "sequence = sequence + 1",
                _ => "revision = revision + 1",
            };
            row.manager
                .control
                .lock_for_tests()
                .execute_batch(&format!(
                    "DROP TRIGGER record_change_settles_once;
                     DROP TRIGGER record_change_pending_stays;
                     DROP TRIGGER record_change_place_on_update;
                     UPDATE record_changes SET {change} WHERE command = '{}';",
                    row.command
                ))
                .unwrap();
            let before = row.row();
            let served = row.land();
            let settled = row.settle(&row.of(), None, row.applied(served));
            let Settled::Invariant(reason) = &settled else {
                panic!("{case}: {settled:?}");
            };
            assert_eq!(
                *reason,
                stop_reason(
                    &row.command,
                    "the row of the change names another place or another revision"
                ),
                "{case}"
            );
            assert_eq!(row.row(), before, "{case}");
            assert_eq!(
                row.state(&row.id).map(|(state, _)| state),
                Some(ZoneState::Stopped)
            );
        }
    }

    /// The stored answer of a refused append names no file: its detail is the fixed sentence, and
    /// the reason, path and all, is the problem of the command alone.
    #[test]
    fn a_refused_append_answers_with_no_path() {
        let row = pending_row(false);
        let reason = "/var/lib/tadoru/zones/example-test/updates.jnl: the journal takes no append";
        let Settlement::Refused { problem, body, .. } = row.refused(reason) else {
            panic!("a refusal");
        };
        let body: serde_json::Value = serde_json::from_slice(body.as_bytes()).unwrap();
        assert_eq!(
            body["detail"],
            "the journal refused the change before it wrote anything"
        );
        let text = body.to_string();
        assert!(
            !text.split(['"', ' ']).any(|word| word.starts_with('/')
                && word.len() > 1
                && !word.starts_with("/problems/")),
            "{text}"
        );
        assert_eq!(problem, reason);
    }
}
