//! The way out of each stop that the recovery of a start makes for a change of records: with the
//! server stopped, a cut below the place of the change and a remake of the journal take the zone,
//! though the replay does not stop it, and the next start serves it.

#[cfg(debug_assertions)]
use crate::command::journal::record_submit::tests::DamageLedger as _;
#[cfg(debug_assertions)]
use dns_proto::Serial;
#[cfg(debug_assertions)]
use tadoru_core::CommandId;
#[cfg(debug_assertions)]
use tadoru_core::UnixSeconds;

use super::pending::{crashed, journal_cut, journal_remake};
#[cfg(debug_assertions)]
use super::pending::{pending_at, row};
use super::two_zones;
#[cfg(debug_assertions)]
use super::{crashed_after_its_frame, file_journal, id, settled_by_another, stop_of};
use crate::command::journal::record_submit::LandStep;
#[cfg(debug_assertions)]
use crate::command::journal::updates::tests::{
    add, command as update, journal, restarted_recovered,
};

/// The stops of the recovery, each on a disk of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(debug_assertions)]
enum Stop {
    /// A `failed` row whose frame the journal holds.
    SettledWithItsFrame,
    /// A pending row whose place the ledger gives to another command.
    AnotherHolder,
    /// A pending row with a freeze at its place, with its digest. Only a frame made by hand is
    /// such a freeze, and the journal then ends in it.
    AnotherKind,
    /// A pending row below the base of the journal.
    BasePastIt,
    /// A change of records with no row, whose frame the journal holds.
    NoRow,
    /// Two pending rows in the zone.
    TwoPending,
}

/// A disk on which the recovery of the next start stops example-test for `stop`, with the command
/// that the reason names.
#[cfg(debug_assertions)]
fn stopped_for(stop: Stop) -> (tempfile::TempDir, CommandId) {
    let (dir, manager, live) = two_zones();
    let command = match stop {
        Stop::SettledWithItsFrame => {
            let (key, command) = crashed_after_its_frame(&manager, "k1");
            let failed = super::super::decide::not_in_journal(&command, "a test").unwrap();
            settled_by_another(&manager, &key, &command, failed);
            command
        }
        Stop::AnotherHolder => {
            let (_, command) = crashed(&manager, "k1", LandStep::Append);
            let connection = manager.control.lock_for_tests();
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES ('other', 'dynamic-update', 'an update', 'activated', 1)",
                    [],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES ('other', ?1, 2)",
                    [file_journal(&dir).as_slice()],
                )
                .unwrap();
            drop(connection);
            command
        }
        Stop::AnotherKind => {
            let (_, command) = crashed(&manager, "k1", LandStep::Row);
            let path = journal(&dir);
            let mut bytes = std::fs::read(&path).unwrap();
            let digest = crate::command::journal::updates::command_digest(&command);
            zone::journal::Transaction::freeze(2, Serial::new(2), 190, digest)
                .write(&mut bytes)
                .unwrap();
            std::fs::write(&path, bytes).unwrap();
            command
        }
        Stop::BasePastIt => {
            let (_, command) = crashed(&manager, "k1", LandStep::Row);
            let path = journal(&dir);
            let bytes = std::fs::read(&path).unwrap();
            let mut header = zone::journal::read(&bytes).unwrap().header;
            header.base = 2;
            header.base_checksum = [9; 32];
            let mut raised = Vec::new();
            header.write(&mut raised);
            std::fs::write(&path, raised).unwrap();
            manager
                .control
                .record_pruned_base(file_journal(&dir), 2, [9; 32])
                .unwrap();
            command
        }
        Stop::NoRow => {
            let (key, command) = crashed(&manager, "k1", LandStep::Append);
            manager
                .control
                .lock_for_tests()
                .damage_ledger(&format!(
                    "DROP TRIGGER record_change_pending_stays;
                     DELETE FROM record_changes WHERE key_id = x'{}';",
                    crate::command::stopped::remake::hex(&key.octets())
                ))
                .unwrap();
            command
        }
        Stop::TwoPending => {
            let (_, command) = crashed(&manager, "k1", LandStep::Append);
            pending_at(&manager, &dir, &live, "k2", 2);
            command
        }
    };
    drop((manager, live));
    (dir, command)
}

/// Each stop of the recovery of a start for a change of records ends with a cut below its place and
/// with a remake, as the reason says. Neither journal command refuses the zone, though the replay
/// alone does not stop it, and the next start serves the zone with nothing owed: the pending rows
/// settle `unknown`, and a settled row agrees with the journal. A base past the place keeps a cut
/// below the place from it, and the refusal names the remake, its way out. A journal that ends in a
/// freeze with the digest of the change keeps it from both, by the rule that no journal command
/// drops a freeze: the refusal names the freeze, not the stop.
#[cfg(debug_assertions)]
#[test]
fn a_cut_or_a_remake_takes_a_zone_that_the_start_stops() {
    let stops = [
        Stop::SettledWithItsFrame,
        Stop::AnotherHolder,
        Stop::AnotherKind,
        Stop::BasePastIt,
        Stop::NoRow,
        Stop::TwoPending,
    ];
    for stop in stops {
        for way in ["cut", "remake"] {
            let case = format!("{stop:?}, {way}");
            let (dir, command) = stopped_for(stop);
            let (manager, live, replayed, _recovered) = restarted_recovered(&dir);
            let reason = stop_of(&live, &id()).unwrap_or_else(|| panic!("{case}: served"));
            assert!(reason.contains(command.as_str()), "{case}: {reason}");
            assert!(
                !replayed.stopped.is_empty(),
                "{case}: the start publishes the stop"
            );
            drop((manager, live));
            let taken = match way {
                "cut" => journal_cut(&dir, 1),
                _ => journal_remake(&dir),
            };
            if stop == Stop::AnotherKind {
                let refused = taken.expect_err("the freeze stays");
                assert!(
                    refused.to_string().contains("ends in the freeze"),
                    "{case}: {refused}"
                );
                continue;
            }
            if stop == Stop::BasePastIt && way == "cut" {
                let refused = taken.expect_err("below the base");
                assert!(
                    refused.to_string().contains("below the floor")
                        && refused.to_string().contains("journal remake"),
                    "{case}: {refused}"
                );
                continue;
            }
            assert!(taken.is_ok(), "{case}: {taken:?}");
            // The journal that the start stopped for a change of records reads whole, ends
            // thawed and is a first journal, and the frames that a cut drops hold no freeze and
            // no thaw, so the cut and the remake each record that they read it.
            let made = state::ControlStore::open(&dir.path().join("state"))
                .unwrap()
                .journals_of(id().as_str(), &[])
                .unwrap()
                .last()
                .map(|journal| journal.row.freeze_read);
            assert_eq!(made, Some(Some(state::FreezeRead::Read)), "{case}");
            let (manager, live, replayed, recovered) = restarted_recovered(&dir);
            assert_eq!(stop_of(&live, &id()), None, "{case}");
            assert!(
                replayed.stopped.is_empty(),
                "{case}: {:?}",
                replayed.stopped
            );
            assert!(
                recovered.stopped.is_empty(),
                "{case}: {:?}",
                recovered.stopped
            );
            assert!(manager.owed_barrier(&id()).is_none(), "{case}");
            manager
                .zones()
                .submit_update(update("u9", add("z", 9)), UnixSeconds::new(400))
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            if stop == Stop::AnotherHolder {
                let sent = crate::command::journal::record_submit::tests::submission(
                    "example-test",
                    "k1",
                    None,
                    "op",
                );
                assert!(
                    matches!(
                        row(&manager, &sent.key()).result(),
                        state::RecordResult::Settled {
                            settled: state::RecordSettled::Unknown { .. },
                            ..
                        }
                    ),
                    "{case}"
                );
            }
        }
    }
}

/// A zone that the start does not stop for a change of records, nor for its journal, is still
/// refused by both journal commands, as before.
#[test]
fn a_cut_or_a_remake_refuses_a_zone_that_the_start_serves() {
    let (dir, manager, _live) = two_zones();
    crashed(&manager, "k1", LandStep::Append);
    drop(manager);
    for refused in [journal_cut(&dir, 1), journal_remake(&dir)] {
        let refused = refused.expect_err("refused");
        assert!(
            refused.to_string().contains("the start does not stop it"),
            "{refused}"
        );
    }
}
