//! The audit arm of the rounds that prune the record changes.
//!
//! One batch a tick. It builds the bases of the journals of the running revision in the same hold
//! of the lock of the applier as its delete, so no generation and no rollback comes between the
//! bases and the commit: each needs that lock. Where the bases do not read, its batch deletes
//! nothing, because bases that read too little would let a pinned command go.

use super::prune_rounds::{Batch, PruneFailure};
use crate::command::ConfigManager;
use crate::command::journal::record_submit::{RECORD_LIMITS, RecordChangeAnswer};
use tadoru_core::UnixSeconds;

/// The commands of the audit that one batch deletes at most. The audit takes one batch a tick, so
/// the bases of every zone are built once a tick.
pub const AUDIT_BATCH: usize = 100;

/// The failure of a batch whose bases did not read, with the detail of the answer that a request
/// would get.
fn bases_failure(answer: RecordChangeAnswer) -> PruneFailure {
    PruneFailure::Bases(match answer {
        RecordChangeAnswer::Again { detail, .. } | RecordChangeAnswer::Internal { detail, .. } => {
            detail
        }
        RecordChangeAnswer::Stored(_) | RecordChangeAnswer::KeyReused { .. } => {
            String::from("an answer that the bases do not give")
        }
    })
}

impl ConfigManager {
    /// One batch of the prune of the audit, under the lock of the applier from the bases of the
    /// running revision to the commit, at the time that `clock` gives right after the lock is
    /// held. The batch goes into `done` before the lock goes, so a panic after the commit loses no
    /// count. `done` stays empty where the applier is closed.
    pub(in crate::command) fn audit_batch(
        &self,
        clock: &dyn Fn() -> i64,
        _timer: &dyn Fn() -> std::time::Instant,
        done: &mut Option<Batch>,
    ) {
        let Ok(applying) = self.hold_applying() else {
            return;
        };
        let now = clock();
        let outcome = self.audit_held(now);
        let more = matches!(outcome, Ok(rows) if rows >= AUDIT_BATCH);
        *done = Some(Batch {
            outcome,
            marked: super::prune_rounds::Marked::default(),
            more,
        });
        // After the commit, with the lock still held, as the drop that publishes the view.
        #[cfg(test)]
        if let Some(hook) = AROUND_DELETE.with(std::cell::Cell::get) {
            hook(self);
        }
        drop(applying);
    }

    /// The bases and the delete of [`ConfigManager::audit_batch`], with the lock held.
    fn audit_held(&self, now: i64) -> Result<usize, PruneFailure> {
        let revision = self
            .live
            .as_ref()
            .map(|live| live.snapshot().revision)
            .ok_or(PruneFailure::NoConfiguration)?;
        #[cfg(test)]
        BASES_BUILT.with(|built| built.set(built.get() + 1));
        let bases = self
            .journal_bases(revision.value())
            .map_err(bases_failure)?;
        #[cfg(test)]
        if let Some(hook) = AROUND_DELETE.with(std::cell::Cell::get) {
            hook(self);
        }
        self.control
            .prune_record_audit(UnixSeconds::new(now), &RECORD_LIMITS, &bases, AUDIT_BATCH)
            .map_err(|error| PruneFailure::Store(error.to_string()))
    }
}

#[cfg(test)]
thread_local! {
    /// The builds of the bases by the audit, which a test counts.
    static BASES_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Run by a test right before the delete and right after its commit, with the lock held, on
    /// the thread of the batch.
    static AROUND_DELETE: std::cell::Cell<Option<fn(&ConfigManager)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;
    use std::time::Instant;
    use tadoru_core::Revision;
    use tadoru_core::UnixSeconds;

    use tadoru_core::CommandId;

    use super::*;
    use crate::command::prune::prune_rounds::{PruneEvent, PruneKind};
    use crate::command::prune::record_prune::tests::{DAY, of_kind, settled};

    /// The age past which the audit takes a command, from its arrival at 50.
    const OLD: i64 = 50 + 90 * DAY + 10;

    /// A command of a record change whose row left, kept as audit, of zone `example-test`, with
    /// its place at `sequence` of `journal`, as a start and a settlement leave it, at 50. The place
    /// replaces the place of another command there, such as the update of [`serving_a_journal`].
    #[cfg(debug_assertions)]
    fn kept(manager: &ConfigManager, n: u8, (journal, sequence): ([u8; 16], u64)) -> CommandId {
        let command = state::RecordKey::new([0x40; 16]).command([n; 16]).unwrap();
        let connection = manager.control.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, revision, origin, actor, summary, state, problem, \
                 generation, received_at, finished_at) \
                 VALUES (?1, NULL, 'api', 'op', 'kept', 'activated', NULL, NULL, 50, 50)",
                [command.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
                [command.as_str()],
            )
            .unwrap();
        let hex: String = journal.iter().map(|octet| format!("{octet:02x}")).collect();
        connection
            .execute(
                &format!(
                    "INSERT OR REPLACE INTO journal_places (command, journal, sequence) \
                     VALUES (?1, X'{hex}', {sequence})"
                ),
                [command.as_str()],
            )
            .unwrap();
        command
    }

    fn held(manager: &ConfigManager, command: &CommandId) -> bool {
        manager.control.get(command).unwrap().is_some()
    }

    /// The zone `example-test` served, with one update in its journal, and the id of that journal.
    fn serving_a_journal() -> (tempfile::TempDir, ConfigManager, [u8; 16]) {
        use crate::command::journal::updates::tests::{add, command as update, serving};
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
            .unwrap();
        let id = zone::ZoneId::new("example-test").unwrap();
        let journal = match manager.head(&id) {
            Some(crate::command::journal::updates::Head::At { place, .. }) => place.journal,
            other => panic!("{other:?}"),
        };
        (dir, manager, journal)
    }

    /// The audit takes an old command whose place no journal of the running revision pins, and
    /// keeps an old command at the place of the update in the current journal, in one batch.
    /// Break: the audit with empty bases, which takes both.
    #[cfg(debug_assertions)]
    #[test]
    fn the_audit_takes_the_old_commands_that_no_journal_pins() {
        let (_dir, manager, journal) = serving_a_journal();
        let pinned = kept(&manager, 1, (journal, 1));
        let loose = kept(&manager, 2, ([7; 16], 2));
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(OLD), &|| false, &|| start, 0);
        assert_eq!(
            of_kind(&rounds.events, PruneKind::Audit),
            [PruneEvent {
                kind: PruneKind::Audit,
                outcome: Ok(1),
                marked: Default::default()
            }]
        );
        assert!(held(&manager, &pinned));
        assert!(!held(&manager, &loose));
    }

    thread_local! {
        static LOCK_SEEN: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
    }

    /// The clock of the audit is read with the lock held, and the lock is held right before the
    /// delete and right after it, with no other thread and no sleep: the delete is the one call
    /// between the two, so the lock is held through its commit. Breaks: the clock read before the
    /// lock; the lock let go between the bases and the delete.
    #[cfg(debug_assertions)]
    #[test]
    fn the_audit_holds_the_lock_from_its_bases_to_its_commit() {
        let (_dir, manager, _journal) = serving_a_journal();
        let loose = kept(&manager, 2, ([7; 16], 2));
        LOCK_SEEN.with(|seen| seen.borrow_mut().clear());
        AROUND_DELETE.with(|hook| {
            hook.set(Some(|manager: &ConfigManager| {
                let held = manager.applier.held_for_tests();
                LOCK_SEEN.with(|seen| seen.borrow_mut().push(held));
            }));
        });
        let clock_held = std::cell::Cell::new(false);
        let clock = || {
            clock_held.set(manager.applier.held_for_tests());
            OLD
        };
        let batch = manager
            .one_batch(ConfigManager::audit_batch, &clock)
            .unwrap();
        AROUND_DELETE.with(|hook| hook.set(None));
        assert_eq!(batch.outcome, Ok(1));
        assert!(clock_held.get(), "the clock before the lock");
        assert_eq!(
            LOCK_SEEN.with(|seen| seen.borrow().clone()),
            [true, true],
            "the lock before and after the delete"
        );
        assert!(!held(&manager, &loose));
        assert!(
            !manager.applier.held_for_tests(),
            "the lock goes after the batch"
        );
    }

    /// One tick builds the bases once and runs one batch of the audit, whatever its backlog, while
    /// the window takes its batches. Breaks: the audit again in a round; the bases built for each
    /// batch.
    #[cfg(debug_assertions)]
    #[test]
    fn a_tick_builds_the_bases_once_and_takes_one_audit_batch() {
        let (_dir, manager, _journal) = serving_a_journal();
        for n in 0..150u8 {
            kept(&manager, n, ([7; 16], u64::from(n) + 2));
        }
        BASES_BUILT.with(|built| built.set(0));
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(OLD), &|| false, &|| start, 0);
        assert_eq!(
            of_kind(&rounds.events, PruneKind::Audit),
            [PruneEvent {
                kind: PruneKind::Audit,
                outcome: Ok(AUDIT_BATCH),
                marked: Default::default()
            }]
        );
        assert_eq!(BASES_BUILT.with(std::cell::Cell::get), 1);
    }

    /// A zone that a rollback lists with no anchor pins its journals from 0: its old
    /// command at the first place of its journal stays, while an old command that no journal pins
    /// goes.
    #[cfg(debug_assertions)]
    #[test]
    fn a_listed_zone_keeps_its_old_commands_from_zero() {
        use crate::command::journal::updates::tests::{generation, note};
        let (_dir, manager, journal) = serving_a_journal();
        generation(&manager, "note", note(), 250);
        generation(
            &manager,
            "back",
            crate::Payload::Rollback {
                to: Revision::new(1),
            },
            300,
        );
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let pinned = kept(&manager, 1, (journal, 0));
        let loose = kept(&manager, 2, ([7; 16], 2));
        assert_eq!(
            manager
                .one_batch(ConfigManager::audit_batch, &|| OLD)
                .unwrap()
                .outcome,
            Ok(1)
        );
        assert!(held(&manager, &pinned));
        assert!(!held(&manager, &loose));
    }

    /// The shape of a restore: the journal of the zone is gone from the disk, and the adoption of
    /// the configuration, which a restore submits, lists the zone with no anchor. The journal that
    /// the ledger still knows pins from 0, so its old command stays, as the rule that a zone listed
    /// with no anchor pins every journal of its own from 0 has it. Break: the rule that such a
    /// journal pins nothing.
    #[cfg(debug_assertions)]
    #[test]
    fn a_zone_listed_by_an_adoption_keeps_the_commands_of_its_lost_journal() {
        use crate::command::journal::updates::tests::journal as journal_file;
        let (dir, manager, journal) = serving_a_journal();
        std::fs::remove_file(journal_file(&dir)).unwrap();
        manager
            .submit(
                crate::command::tests::command("adopt", crate::Payload::Adopt),
                UnixSeconds::new(300),
            )
            .unwrap();
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        let pinned = kept(&manager, 1, (journal, 0));
        let loose = kept(&manager, 2, ([7; 16], 2));
        assert_eq!(
            manager
                .one_batch(ConfigManager::audit_batch, &|| OLD)
                .unwrap()
                .outcome,
            Ok(1)
        );
        assert!(held(&manager, &pinned));
        assert!(!held(&manager, &loose));
    }

    /// Where the bases do not read, the audit deletes nothing and gives a failure, and the window
    /// goes on: a journal whose header does not read, and no configuration published. The failure
    /// carries the detail of the bases, not the text of a Rust type. Break: an audit with the bases
    /// it could read.
    #[cfg(debug_assertions)]
    #[test]
    fn bases_that_do_not_read_keep_every_audit_command() {
        use crate::command::journal::updates::tests::journal;
        let (dir, manager, _journal) = serving_a_journal();
        let loose = kept(&manager, 2, ([7; 16], 2));
        settled(&manager, 1, OLD - 2 * DAY);
        std::fs::write(journal(&dir), b"not a journal").unwrap();
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(OLD), &|| false, &|| start, 0);
        let audit = of_kind(&rounds.events, PruneKind::Audit);
        assert!(
            matches!(
                &audit[..],
                [PruneEvent { outcome: Err(PruneFailure::Bases(detail)), .. }]
                    if detail.contains("does not read") && !detail.contains("Again")
            ),
            "{audit:?}"
        );
        assert!(held(&manager, &loose));
        assert_eq!(of_kind(&rounds.events, PruneKind::Window)[0].outcome, Ok(1));

        let (_dir, manager) = crate::command::tests::manager();
        assert_eq!(
            manager
                .one_batch(ConfigManager::audit_batch, &|| OLD)
                .unwrap()
                .outcome,
            Err(PruneFailure::NoConfiguration)
        );
    }

    /// An internal answer of the bases gives its detail alone.
    #[test]
    fn an_internal_answer_of_the_bases_gives_its_detail() {
        let failure = bases_failure(RecordChangeAnswer::Internal {
            rule: "internal",
            detail: String::from("no span"),
        });
        assert_eq!(failure, PruneFailure::Bases(String::from("no span")));
        assert_eq!(
            failure.to_string(),
            "the bases of the journals do not read: no span"
        );
    }

    /// A batch that panics with the lock held lets the lock go as it unwinds, the rounds give its
    /// event, and the next batch takes the lock and runs.
    #[cfg(debug_assertions)]
    #[test]
    fn a_batch_that_panics_lets_the_next_batch_run() {
        let (_dir, manager, _journal) = serving_a_journal();
        let loose = kept(&manager, 2, ([7; 16], 2));
        AROUND_DELETE.with(|hook| hook.set(Some(|_: &ConfigManager| panic!("a test"))));
        let start = Instant::now();
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(OLD), &|| false, &|| start, 1);
        AROUND_DELETE.with(|hook| hook.set(None));
        assert_eq!(
            rounds.events,
            [PruneEvent {
                kind: PruneKind::Audit,
                outcome: Err(PruneFailure::Panicked),
                marked: Default::default()
            }]
        );
        assert!(held(&manager, &loose));
        assert_eq!(
            manager
                .one_batch(ConfigManager::audit_batch, &|| OLD)
                .unwrap()
                .outcome,
            Ok(1)
        );
        assert!(!held(&manager, &loose));
    }

    /// The start runs one batch of each prune after the recovery and the replay: the window takes
    /// a row past its window, and the audit, with the bases of the revision that the replay
    /// published, takes an old command that no journal pins and keeps one that the replayed chain
    /// pins. Before the replay, the audit has no revision to read and deletes nothing.
    /// Break: the batch of the start before the replay.
    #[cfg(debug_assertions)]
    #[test]
    fn the_start_prunes_after_the_recovery_and_the_replay() {
        use crate::command::journal::updates::tests::restarted_with;
        let (dir, manager, journal) = serving_a_journal();
        let pinned = kept(&manager, 1, (journal, 1));
        let loose = kept(&manager, 2, ([7; 16], 2));
        settled(&manager, 3, OLD - 2 * DAY);
        drop(manager);
        let early = RefCell::new(None);
        let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
            *early.borrow_mut() = Some(manager.prune_at_start(&|| UnixSeconds::new(OLD)));
            // The early batch of the window went; the next start finds a row again.
            settled(manager, 4, OLD - 2 * DAY);
        });
        let early = early.into_inner().unwrap();
        let audit = of_kind(&early.events, PruneKind::Audit);
        assert!(
            matches!(
                &audit[..],
                [PruneEvent {
                    outcome: Err(_),
                    ..
                }]
            ),
            "{early:?}"
        );
        assert!(
            held(&manager, &loose),
            "nothing of the audit before the replay"
        );
        let rounds = manager.prune_at_start(&|| UnixSeconds::new(OLD));
        let event = |kind, outcome| PruneEvent {
            kind,
            outcome,
            marked: Default::default(),
        };
        // The ledger arm runs too, in its start hold, and the commands of the audit are not its.
        let ledger = PruneEvent {
            marked: crate::command::Marked {
                hold: Some(crate::command::HoldPhase::Held),
                ..Default::default()
            },
            ..event(PruneKind::Ledger, Ok(0))
        };
        assert_eq!(
            rounds.events,
            [
                event(PruneKind::Window, Ok(1)),
                event(PruneKind::Audit, Ok(1)),
                ledger,
            ]
        );
        assert!(held(&manager, &pinned));
        assert!(!held(&manager, &loose));
    }

    thread_local! {
        static CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// A real batch of the audit that panics after its commit, with the lock still held, as the
    /// drop that publishes the view can: the rounds keep the count of the commit, and end with the
    /// panic. Break: the batch built after the lock goes.
    #[cfg(debug_assertions)]
    #[test]
    fn a_panic_after_the_commit_of_the_audit_keeps_its_count() {
        let (_dir, manager, _journal) = serving_a_journal();
        let loose = kept(&manager, 2, ([7; 16], 2));
        CALLS.with(|calls| calls.set(0));
        AROUND_DELETE.with(|hook| {
            hook.set(Some(|_: &ConfigManager| {
                let call = CALLS.with(|calls| {
                    calls.set(calls.get() + 1);
                    calls.get()
                });
                if call == 2 {
                    panic!("after the commit");
                }
            }));
        });
        let start = Instant::now();
        // The turn puts the audit first.
        let rounds = manager.prune_rounds(&|| UnixSeconds::new(OLD), &|| false, &|| start, 1);
        AROUND_DELETE.with(|hook| hook.set(None));
        assert_eq!(
            rounds.events,
            [PruneEvent {
                kind: PruneKind::Audit,
                outcome: Ok(1),
                marked: Default::default()
            }]
        );
        assert_eq!(
            rounds.end,
            crate::command::prune::prune_rounds::RoundsEnd::Panicked
        );
        assert!(!held(&manager, &loose), "the delete committed");
        assert!(manager.hold_applying().is_ok(), "the lock went");
    }

    /// A zone listed with no anchor pins its old commands from 0, and they count against the pinned
    /// bound of the whole server: a change of the journal of another zone meets `PinnedServer`.
    #[cfg(debug_assertions)]
    #[test]
    fn a_listed_zone_counts_against_the_pinned_bound_of_the_server() {
        use crate::command::journal::updates::tests::{generation, note};
        let (_dir, manager, journal) = serving_a_journal();
        generation(&manager, "note", note(), 250);
        generation(
            &manager,
            "back",
            crate::Payload::Rollback {
                to: Revision::new(1),
            },
            300,
        );
        kept(&manager, 1, (journal, 0));
        let revision = manager.live.as_ref().unwrap().snapshot().revision;
        let bases = manager.journal_bases(revision.value()).unwrap();
        let limits = state::RecordLimits {
            server_pinned: std::num::NonZeroU64::MIN,
            ..crate::command::prune::record_prune::tests::WIDE
        };
        let request = state::RecordRequest {
            key: state::RecordKey::new([0x61; 16]),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision,
            zone: "other-zone",
            user: "operator",
            summary: "zone records",
            counts_shared_quotas: true,
            kind: state::RecordKind::Change,
        };
        let started = manager.control.start_record_change(
            &request,
            &limits,
            &bases,
            UnixSeconds::new(OLD),
            |_| state::RecordStart::Pending {
                place: state::RecordPlace::new(state::JournalPlace {
                    journal: [0x62; 16],
                    sequence: 1,
                })
                .unwrap(),
                outcomes: state::RecordOutcomes::new(
                    vec![state::RecordOutcome {
                        list: state::RecordList::Add,
                        acted: true,
                    }],
                    dns_proto::Serial::new(1),
                )
                .unwrap(),
            },
        );
        assert!(
            matches!(started, Ok(state::RecordStarted::PinnedServer)),
            "{started:?}"
        );
    }
}
