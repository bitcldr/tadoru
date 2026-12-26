//! The window arm of the rounds that prune the record changes.
//!
//! A batch holds the lock of the applier for itself alone and reads the clock right after it takes
//! the lock. A request of a record change reads its clock under the same lock after its barrier,
//! so the two read the clock in the order of the lock, and a row that a prune deleted answers no
//! request after it. A repeat that answers before the lock reads its row in one read of
//! the store, which comes wholly before or wholly after the transaction of a batch.

use super::prune_rounds::{Batch, PruneFailure};
use crate::command::ConfigManager;
use crate::command::applying::Purpose;
use tadoru_core::UnixSeconds;

/// The rows of `record_changes` that one batch of the window deletes at most.
pub const WINDOW_BATCH: usize = 100;

impl ConfigManager {
    /// One batch of the prune of the window, under the lock of the applier, at the time that
    /// `clock` gives right after the lock is held. The batch goes into `done` before the lock
    /// goes, so a panic as the view is published loses no count. `done` stays empty where the
    /// applier is closed.
    pub(in crate::command) fn window_batch(
        &self,
        clock: &dyn Fn() -> i64,
        _timer: &dyn Fn() -> std::time::Instant,
        done: &mut Option<Batch>,
    ) {
        let Ok(applying) = self.hold_for(Purpose::Ledger) else {
            return;
        };
        let now = clock();
        let outcome = self
            .control
            .prune_record_changes(UnixSeconds::new(now), WINDOW_BATCH)
            .map_err(|error| PruneFailure::Store(error.to_string()));
        let more = matches!(outcome, Ok(rows) if rows >= WINDOW_BATCH);
        *done = Some(Batch {
            outcome,
            marked: super::prune_rounds::Marked::default(),
            more,
        });
        drop(applying);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(in crate::command) mod tests {
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::time::Instant;

    use dns_proto::Serial;
    use tadoru_core::Revision;

    use super::*;
    use crate::command::journal::record_change::{
        CallerId, IdempotencyKey, QuotaScope, RecordSubmission,
    };
    use crate::command::journal::record_submit::{RecordChangeAnswer, RecordChangeOutcome};
    use crate::command::prune::prune_rounds::{PruneEvent, PruneKind};

    pub(in crate::command) const WIDE: state::RecordLimits = state::RecordLimits {
        caller_journal: NonZeroU64::MAX,
        caller_quiet: NonZeroU64::MAX,
        zone_journal: NonZeroU64::MAX,
        server_journal: NonZeroU64::MAX,
        audit_rows: NonZeroU64::MAX,
        audit_seconds: NonZeroU64::MAX,
        zone_pinned: NonZeroU64::MAX,
        server_pinned: NonZeroU64::MAX,
    };

    /// A day after which a settled row answers no more.
    pub(in crate::command) const DAY: i64 = state::RECORD_CHANGE_WINDOW;

    fn request(key: [u8; 16]) -> state::RecordRequest<'static> {
        state::RecordRequest {
            key: state::RecordKey::new(key),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(1),
            zone: "a-test",
            user: "operator",
            by: Box::leak(Box::new(tadoru_core::Acting::server())),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: state::RecordKind::Change,
        }
    }

    fn outcomes(acted: bool) -> state::RecordOutcomes {
        state::RecordOutcomes::new(
            vec![state::RecordOutcome {
                list: state::RecordList::Add,
                acted,
            }],
            Serial::new(1),
        )
        .unwrap()
    }

    /// A settled `unchanged` row of the key of `octet`, at `at`.
    pub(in crate::command) fn settled(manager: &ConfigManager, octet: u8, at: i64) {
        settled_key(manager, [octet; 16], at);
    }

    /// A settled `unchanged` row of the key `key`, at `at`.
    pub(in crate::command) fn settled_key(manager: &ConfigManager, key: [u8; 16], at: i64) {
        let started = manager.control.start_record_change(
            &request(key),
            &WIDE,
            &state::JournalBases::new(Revision::new(1)),
            UnixSeconds::new(at),
            |_| state::RecordStart::Unchanged {
                outcomes: outcomes(false),
                version: state::RecordsVersion::new([5; 16]),
                body: state::AnswerBody::new(b"{}".to_vec()).unwrap(),
            },
        );
        assert!(
            matches!(started, Ok(state::RecordStarted::New(_))),
            "{started:?}"
        );
    }

    /// A pending row of the key of `octet`, at `at`.
    fn pending(manager: &ConfigManager, octet: u8, at: i64) {
        let started = manager.control.start_record_change(
            &request([octet; 16]),
            &WIDE,
            &state::JournalBases::new(Revision::new(1)),
            UnixSeconds::new(at),
            |_| state::RecordStart::Pending {
                place: state::RecordPlace::new(state::JournalPlace {
                    journal: [octet; 16],
                    sequence: 1,
                })
                .unwrap(),
                outcomes: outcomes(true),
            },
        );
        assert!(
            matches!(started, Ok(state::RecordStarted::New(_))),
            "{started:?}"
        );
    }

    fn stored(manager: &ConfigManager, octet: u8, now: i64) -> bool {
        manager
            .control
            .stored_record_change(&state::RecordKey::new([octet; 16]), UnixSeconds::new(now))
            .unwrap()
            .is_some()
    }

    /// The events of `kind` alone.
    pub(in crate::command) fn of_kind(events: &[PruneEvent], kind: PruneKind) -> Vec<PruneEvent> {
        events
            .iter()
            .filter(|event| event.kind == kind)
            .cloned()
            .collect()
    }

    /// The clock of a batch is read with the lock of the applier held: a clock that fails where it
    /// is read without it passes. Break: the clock read before the lock.
    #[test]
    fn the_clock_of_a_batch_is_read_under_the_lock() {
        let (_dir, manager) = crate::command::tests::manager();
        let clock = || {
            assert!(
                manager.applier.held_for_tests(),
                "the clock was read without the lock"
            );
            1_000
        };
        let batch = manager
            .one_batch(ConfigManager::window_batch, &clock)
            .unwrap();
        assert_eq!(batch.outcome, Ok(0));
    }

    /// The window: a row settled more than a day before the clock goes, a row in its window and a
    /// pending row stay, and a batch takes 100 rows at most, so a backlog of 250 takes three.
    #[test]
    fn the_window_takes_what_answers_no_more_in_batches_of_100() {
        let (_dir, manager) = crate::command::tests::manager();
        let now = 10 * DAY;
        settled(&manager, 1, now - DAY - 1);
        settled(&manager, 2, now - 10);
        pending(&manager, 3, now - 2 * DAY);
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(now), &|| false, &|| start, 0);
        assert_eq!(
            of_kind(&rounds.events, PruneKind::Window),
            [PruneEvent {
                kind: PruneKind::Window,
                outcome: Ok(1),
                marked: Default::default()
            }]
        );
        assert!(stored(&manager, 2, now));
        assert!(!stored(&manager, 1, now - DAY));

        let (_dir, manager) = crate::command::tests::manager();
        for octet in 0..250u16 {
            let key = u8::try_from(octet % 250).unwrap();
            settled(&manager, key, now - 2 * DAY - i64::from(octet));
        }
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(now), &|| false, &|| start, 0);
        let rows: Vec<_> = of_kind(&rounds.events, PruneKind::Window)
            .iter()
            .map(|event| event.outcome.clone())
            .collect();
        assert_eq!(rows, [Ok(100), Ok(100), Ok(50)]);
    }

    /// A prune and a writer of one process read the clock in the order of the lock. A writer
    /// holds the lock; a prune waits for it; the clock moves past the edge of a row's window; the
    /// writer, which stands for a request that still answers the row at its time, lets go. The
    /// prune that read the clock after it deletes the row.
    #[test]
    fn a_prune_reads_the_clock_after_the_writer_that_held_the_lock() {
        let (_dir, manager) = crate::command::tests::manager();
        let settled_at = 5 * DAY;
        settled(&manager, 1, settled_at);
        let edge = settled_at + DAY;
        let clock = AtomicI64::new(edge - 1);
        let waiting = AtomicBool::new(false);
        let manager = &manager;
        std::thread::scope(|scope| {
            let applying = manager.hold_applying().ok().unwrap();
            let pruner = scope.spawn(|| {
                waiting.store(true, Ordering::SeqCst);
                manager.one_batch(ConfigManager::window_batch, &|| {
                    clock.load(Ordering::SeqCst)
                })
            });
            while !waiting.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            // The request reads its row at its own time, under the lock, and it answers.
            assert!(stored(manager, 1, clock.load(Ordering::SeqCst)));
            clock.store(edge, Ordering::SeqCst);
            drop(applying);
            let batch = pruner.join().unwrap().unwrap();
            assert_eq!(batch.outcome, Ok(1));
        });
        assert!(!stored(manager, 1, edge - 1), "the row is gone for good");
    }

    /// A refusal of the record change of a zone that the server does not hold, under `key`.
    fn refused(key: &str) -> RecordSubmission {
        let lists = zone::Lists {
            add: vec![zone::Sent {
                item: zone::Add {
                    item: zone::Item::new(
                        dns_proto::Name::from_text("h.no-zone.test.").unwrap(),
                        dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
                    ),
                    lifetime: None,
                },
                text: String::from("h.no-zone.test. IN A 192.0.2.9"),
            }],
            ..zone::Lists::default()
        };
        RecordSubmission::new(
            zone::ZoneId::new("no-zone").unwrap(),
            CallerId::new("acct-1").unwrap(),
            &IdempotencyKey::new(key).unwrap(),
            lists,
            None,
            (
                String::from("op"),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            QuotaScope::Shared,
        )
        .unwrap()
    }

    /// The command that the stored answer of `submission` at `now` names.
    fn command_of(manager: &ConfigManager, submission: &RecordSubmission, now: i64) -> String {
        let answer = match manager.zones().submit_record_change(
            submission,
            &|| UnixSeconds::new(now),
            &|| true,
            &|| UnixSeconds::new(now),
        ) {
            RecordChangeOutcome::Answered(RecordChangeAnswer::Stored(stored)) => stored,
            other => panic!("not stored: {other:?}"),
        };
        let body: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        body["command"].as_str().unwrap().to_owned()
    }

    /// A pruned change ends its window for good, end to end through the request path: a repeat that
    /// comes before the prune answers the stored refusal, its fast lookup reading the row before
    /// the transaction of the batch. Once a batch of the window took the row, a repeat with the
    /// clock stepped back inside the old window starts a new command, because the row is gone for
    /// good. Break: a lookup that the clock alone decides.
    #[test]
    fn a_pruned_change_is_new_again_even_where_the_clock_steps_back() {
        let (_dir, manager, _live) = crate::command::journal::updates::tests::serving();
        let sent = refused("k1");
        let at = 1_000;
        let first = command_of(&manager, &sent, at);
        assert_eq!(command_of(&manager, &sent, at + DAY - 1), first, "a repeat");
        assert_eq!(
            manager
                .one_batch(ConfigManager::window_batch, &|| at + DAY + 1)
                .unwrap()
                .outcome,
            Ok(1)
        );
        let again = command_of(&manager, &sent, at + DAY - 100);
        assert_ne!(again, first, "a new command after the prune");
    }

    /// A batch that fails rolls back, gives the failure of the store, and the next batch goes on.
    #[cfg(debug_assertions)]
    #[test]
    fn a_failed_batch_rolls_back_and_the_next_goes_on() {
        let (_dir, manager) = crate::command::tests::manager();
        let now = 10 * DAY;
        settled(&manager, 1, now - 2 * DAY);
        manager
            .control
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER no_delete BEFORE DELETE ON record_changes
                 BEGIN SELECT RAISE(ABORT, 'no delete for the test'); END;",
            )
            .unwrap();
        let failed = manager
            .one_batch(ConfigManager::window_batch, &|| now)
            .unwrap();
        assert!(
            matches!(&failed.outcome, Err(PruneFailure::Store(text)) if text.contains("no delete")),
            "{:?}",
            failed.outcome
        );
        assert!(stored(&manager, 1, now - DAY - DAY / 2));
        manager
            .control
            .lock_for_tests()
            .execute_batch("DROP TRIGGER no_delete")
            .unwrap();
        assert_eq!(
            manager
                .one_batch(ConfigManager::window_batch, &|| now)
                .unwrap()
                .outcome,
            Ok(1)
        );
    }

    /// A closed applier ends the rounds with no event.
    #[test]
    fn a_closed_applier_ends_the_rounds() {
        let (_dir, manager) = crate::command::tests::manager();
        settled(&manager, 1, 0);
        manager.close();
        assert!(
            manager
                .one_batch(ConfigManager::window_batch, &|| 10 * DAY)
                .is_none()
        );
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(10 * DAY), &|| false, &|| start, 0);
        assert!(rounds.events.is_empty());
        assert_eq!(
            rounds.end,
            crate::command::prune::prune_rounds::RoundsEnd::Closed
        );
    }

    #[cfg(debug_assertions)]
    fn rows(manager: &ConfigManager) -> i64 {
        manager
            .control
            .lock_for_tests()
            .query_row("SELECT count(*) FROM record_changes", [], |row| row.get(0))
            .unwrap()
    }

    /// Thirty days of record changes, one an hour, with a tick of the rounds each hour on a clock
    /// of the test, keep about one day of rows: those still in their window. Break: a
    /// window that the clock does not move.
    #[cfg(debug_assertions)]
    #[test]
    fn thirty_days_of_changes_keep_one_day_of_rows() {
        let (_dir, manager) = crate::command::tests::manager();
        let start = Instant::now();
        let hour = 60 * 60;
        for at in 0..30 * 24 {
            let now = DAY + at * hour;
            let mut key = [0x50; 16];
            key[..8].copy_from_slice(&at.to_be_bytes());
            settled_key(&manager, key, now);
            let turn = usize::try_from(at).unwrap();
            manager.prune_rounds(&|| UnixSeconds::new(now), &|| false, &|| start, turn);
        }
        // The rows of the last day, its edge included, and no more.
        assert!((24..=25).contains(&rows(&manager)), "{}", rows(&manager));
    }
}
