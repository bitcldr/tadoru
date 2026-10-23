//! The results of a change of records that this process owes, the stop of a zone whose row and
//! journal disagree, and the one settlement helper (ADR-095 Decision 6, tasks 6b3b to 6b3d of
//! `07-zone-types.md`). The change that lands calls them from task 6b4 on.

use std::sync::Arc;

use tadoru_core::CommandId;

use super::super::updates::{AppendStage, Before, Head, Served};
use super::ConfigManager;
use super::RecordChangeAnswer;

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
    #[expect(dead_code, reason = "task 6b3d settles it")]
    Applied {
        served: Served,
        version: state::RecordsVersion,
        body: state::AnswerBody,
        witnessed: bool,
    },
    /// A settlement `failed` of an append that the journal refused, which the ledger did not
    /// take. Nothing was written, so the journal stands as `before`.
    #[expect(dead_code, reason = "task 6b3d settles it")]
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
#[expect(dead_code, reason = "task 6b3d settles it")]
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
        #[expect(dead_code, reason = "task 6b3d settles it")]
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
