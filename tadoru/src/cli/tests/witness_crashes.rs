//! The crashes of an audited command of `tadoru zone witness`. Each command runs as the command
//! line runs it, and stops through the seam of `config` at a row of the table of the audit, as a
//! crash there leaves the two stores. Then the next start, or a restore, settles the audit row by
//! the id, the lineage and the fingerprint that `applied` holds.

use super::*;
use dns_proto::Serial;

use crate::cli::archive::backup;
use crate::cli::restore::restore;
use crate::cli::zone_command::ZoneWitnessCommand;
use config::WitnessCommandStop as Stop;
use state::{AppliedState, AuditState};

/// The apex of the zone `home-arpa` in wire form.
const HOME: &[u8] = b"\x04home\x04arpa\x00";

/// The apex of no zone in wire form, whose row a `raise` writes.
const OTHER: &[u8] = b"\x05other\x04test\x00";

/// The three audited commands.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Accept,
    Raise,
    Reset,
}

/// What a test does to the stores at a crash, before the next start.
#[derive(Debug, Clone, Copy)]
enum Crash {
    /// The stop alone, or none where the command runs to its end.
    At(Option<Stop>),
    /// A crash after step 1, then the loss of `state.sqlite`.
    AfterStepOneThenLost,
    /// A crash after step 2, and an entry of `applied` whose fingerprint another intent gave.
    AfterStepTwoOtherFingerprint,
}

impl Crash {
    fn stop(self) -> Option<Stop> {
        match self {
            Self::At(stop) => stop,
            Self::AfterStepOneThenLost => Some(Stop::AfterStepOne),
            Self::AfterStepTwoOtherFingerprint => Some(Stop::AfterStepTwo),
        }
    }
}

/// `zone witness` `command`, with the next audited command stopped at `stop`.
fn run(roots: &Roots, command: ZoneWitnessCommand, stop: Option<Stop>) -> Result<(), String> {
    if let Some(stop) = stop {
        config::stop_next_witness_command_for_tests(stop);
    }
    witness::run(roots, command)
}

/// The command of `kind` on `home.arpa`.
fn command(kind: Kind) -> ZoneWitnessCommand {
    let apex = String::from("home.arpa");
    match kind {
        Kind::Accept => ZoneWitnessCommand::Accept { max_expire: None },
        Kind::Raise => ZoneWitnessCommand::Raise {
            apex,
            serial: 9,
            max_expire: None,
            old_serials: None,
        },
        Kind::Reset => ZoneWitnessCommand::Reset { apex },
    }
}

/// A node that serves `home.arpa` after a start, where `kind` has something to write. `accept`
/// meets a lost witness, which stops the zone with no row. `raise` meets the row at 1. `reset`
/// meets a row whose first serial is 1 and whose last serial a raise to 9 and a start moved to 10.
fn ready_for(kind: Kind) -> (tempfile::TempDir, Roots) {
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    match kind {
        Kind::Accept => {
            // The ledger is a part of the same file, so the witness alone goes.
            state::testing::witness_dropped(&roots.state.path).unwrap();
            super::witness_commands::a_start(&roots);
        }
        Kind::Raise => {}
        Kind::Reset => {
            run(&roots, command(Kind::Raise), None).unwrap();
            super::witness_commands::a_start(&roots);
        }
    }
    (dir, roots)
}

/// The row of `apex` in the witness of `roots`, or `None` where it holds none.
fn row(roots: &Roots, apex: &[u8]) -> Option<state::WitnessRow> {
    let store = state::testing::witness(&roots.state.path).unwrap();
    store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == apex)
}

/// Whether the row of `home.arpa` holds what `kind` writes: a row at all for `accept`, a last
/// serial of 9 or past it for `raise`, and the first serial moved to the last for `reset`.
fn lifted(kind: Kind, row: Option<&state::WitnessRow>) -> bool {
    row.is_some_and(|row| match kind {
        Kind::Accept => true,
        Kind::Raise => row.serial == 9 || row.serial.is_ahead_of(Serial::new(9)),
        Kind::Reset => row.first == row.serial && row.first != 1,
    })
}

/// The ids of the audit rows of the ledger of `roots`, in the order of their ids.
fn audit_ids(roots: &Roots) -> Vec<[u8; 16]> {
    let control = state::state_file::testing::control(&roots.state.path).unwrap();
    let connection = control.lock_for_tests();
    let mut statement = connection
        .prepare("SELECT command FROM witness_commands ORDER BY command")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|id| <[u8; 16]>::try_from(id.unwrap()).unwrap())
        .collect()
}

/// The id of the one audit row that the ledger of `roots` holds and `before` does not.
fn new_audit(roots: &Roots, before: &[[u8; 16]]) -> Option<[u8; 16]> {
    let ids: Vec<[u8; 16]> = audit_ids(roots)
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    assert!(ids.len() <= 1, "{ids:?}");
    ids.first().copied()
}

/// How the audit row of `id` stands in the ledger of `roots`.
fn audit_state(roots: &Roots, id: [u8; 16]) -> AuditState {
    state::state_file::testing::control(&roots.state.path)
        .unwrap()
        .witness_command(id)
        .unwrap()
        .unwrap()
        .state
}

/// How the entry of `id` stands in `applied` of the witness of `roots`, or `None`.
fn entry_state(roots: &Roots, id: [u8; 16]) -> Option<AppliedState> {
    let store = state::testing::witness(&roots.state.path).unwrap();
    store.applied(id).unwrap().map(|entry| entry.settled)
}

/// Give the entry of `id` the fingerprint of no intent, as an id that another intent wrote.
fn other_fingerprint(roots: &Roots, id: [u8; 16]) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let changed = store
        .lock_for_tests()
        .execute(
            "UPDATE applied SET fingerprint = zeroblob(32) WHERE command = ?1",
            (id.as_slice(),),
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// For each of `accept`, `raise` and `reset`, a crash at each row of the table of the audit, then
/// the next start. The start settles the audit row by the entry of its id in `applied`: no row
/// before step 1; `failed` after step 1, and `unknown` where the witness was lost since; `applied`
/// after step 2, and `unknown` for an entry whose fingerprint another intent gave; and the entry of
/// a crash inside step 3 takes the `applied` of its audit row. The control: the command that runs
/// to its end. The witness holds the rows of the command exactly where its audit row stands, and
/// stands `applied` where nothing went missing. Breaks run: settle a row at `received` with no
/// entry `applied`, and the crash after step 1 settles `applied` with no lift; leave an open entry
/// whose audit row settled, and the entry of a crash after step 2 or inside step 3 stays open.
#[test]
fn a_crash_at_each_row_of_the_audit_settles_at_the_next_start() {
    let crashes = [
        (Crash::At(Some(Stop::BeforeStepOne)), None, None),
        (
            Crash::At(Some(Stop::AfterStepOne)),
            Some(AuditState::Failed),
            None,
        ),
        (Crash::AfterStepOneThenLost, Some(AuditState::Unknown), None),
        (
            Crash::At(Some(Stop::AfterStepTwo)),
            Some(AuditState::Applied),
            Some(AppliedState::Applied),
        ),
        (
            Crash::AfterStepTwoOtherFingerprint,
            Some(AuditState::Unknown),
            Some(AppliedState::Unknown),
        ),
        (
            Crash::At(Some(Stop::AfterStepThreeInTheLedger)),
            Some(AuditState::Applied),
            Some(AppliedState::Applied),
        ),
        (
            Crash::At(None),
            Some(AuditState::Applied),
            Some(AppliedState::Applied),
        ),
    ];
    for kind in [Kind::Accept, Kind::Raise, Kind::Reset] {
        for (crash, audit, entry) in crashes {
            let case = format!("{kind:?} {crash:?}");
            let (_dir, roots) = ready_for(kind);
            let before = audit_ids(&roots);
            let ran = run(&roots, command(kind), crash.stop());
            assert_eq!(ran.is_ok(), crash.stop().is_none(), "{case}: {ran:?}");
            let id = new_audit(&roots, &before);
            assert_eq!(id.is_some(), audit.is_some(), "{case}");
            // Step 2 wrote the rows and the entry in one transaction, or neither.
            let landed = lifted(kind, row(&roots, HOME).as_ref());
            assert_eq!(landed, entry.is_some(), "{case}");
            match crash {
                Crash::AfterStepOneThenLost => {
                    state::testing::witness_dropped(&roots.state.path).unwrap();
                }
                Crash::AfterStepTwoOtherFingerprint => other_fingerprint(&roots, id.unwrap()),
                Crash::At(_) => {}
            }

            super::witness_commands::a_start(&roots);
            let Some(id) = id else {
                assert!(!lifted(kind, row(&roots, HOME).as_ref()), "{case}");
                continue;
            };
            assert_eq!(Some(audit_state(&roots, id)), audit, "{case}");
            assert_eq!(entry_state(&roots, id), entry, "{case}");
            // A lift stands in the witness only beside its audit row, and an audit row stands
            // `applied` only beside its lift.
            let lifted_now = lifted(kind, row(&roots, HOME).as_ref());
            assert_eq!(lifted_now, entry.is_some(), "{case}");
            if audit == Some(AuditState::Applied) {
                assert!(lifted_now, "{case}");
            }
        }
    }
}

/// A node that served `home.arpa` through one start, with an archive taken while the witness also
/// held a row of `other.test` at 40, after which a reset forgot that row. So the merge of the copy
/// raises the row of `other.test` that a later `raise` writes below 40.
fn raised_in_the_archive() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    let other = |serial: u32| ZoneWitnessCommand::Raise {
        apex: String::from("other.test"),
        serial,
        max_expire: Some(3600),
        old_serials: None,
    };
    run(&roots, other(40), None).unwrap();
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let forget = ZoneWitnessCommand::Reset {
        apex: String::from("other.test"),
    };
    run(&roots, forget, None).unwrap();
    assert!(row(&roots, OTHER).is_none());
    let before = audit_ids(&roots);
    run(&roots, other(30), Some(Stop::AfterStepTwo)).unwrap_err();
    assert_eq!(
        row(&roots, OTHER).map(|row| row.serial),
        Some(Serial::new(30))
    );
    let id = new_audit(&roots, &before).unwrap();
    assert_eq!(entry_state(&roots, id), Some(AppliedState::Open));
    (dir, roots, archive)
}

/// A crash after step 1, then a restore of an archive that carries no ledger, so the ledger here
/// stays and shows its settle: the preflight settles the audit row `failed` before the merge. The
/// control: a crash after step 2 settles `applied`, by its entry. Break run: leave the settle of
/// the ledger here out of the preflight, and the merge settles the row as a restored one,
/// `unknown`.
#[test]
fn a_restore_settles_a_command_of_this_node_before_it_merges() {
    for (stop, settled) in [
        (Stop::AfterStepOne, AuditState::Failed),
        (Stop::AfterStepTwo, AuditState::Applied),
    ] {
        let (dir, roots) = adopted_with_zone(ZONE);
        super::witness_commands::a_start(&roots);
        let archive = dir.path().join("no-ledger.tar.gz");
        super::restore_era::archive_with_no_ledger(&roots, &archive);
        run(&roots, command(Kind::Raise), Some(stop)).unwrap_err();
        let id = new_audit(&roots, &[]).unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        assert_eq!(audit_state(&roots, id), settled, "{stop:?}");
        let entry = (stop == Stop::AfterStepTwo).then_some(AppliedState::Applied);
        assert_eq!(entry_state(&roots, id), entry, "{stop:?}");
    }
}

/// A crash after step 2, then a restore of an archive whose copy raises the same row: the
/// preflight settles the audit row of this node `applied` by its id before the merge, so its entry
/// stays `applied` after the archive's ledger replaced the audit row, and the row holds the 40 of
/// the copy. An entry of the id with another fingerprint settles `unknown`. Break run: leave the
/// settle of the ledger here out of the preflight, and the merge refuses over the open entry.
#[test]
fn a_restore_settles_a_command_after_step_2_by_its_id_before_the_merge() {
    for forged in [false, true] {
        let (_dir, roots, archive) = raised_in_the_archive();
        let id = *audit_ids(&roots)
            .iter()
            .find(|id| entry_state(&roots, **id) == Some(AppliedState::Open))
            .unwrap();
        if forged {
            other_fingerprint(&roots, id);
        }
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let settled = match forged {
            false => AppliedState::Applied,
            true => AppliedState::Unknown,
        };
        assert_eq!(entry_state(&roots, id), Some(settled), "{forged}");
        assert_eq!(
            row(&roots, OTHER).map(|row| row.serial),
            Some(Serial::new(40))
        );
    }
}

/// An archive taken while a command of its node stood at `received`, after a crash after step 1:
/// the restore settles that restored audit row `unknown`, although the node here settles its own
/// copy of it `failed`. The control: an audit row that settled `applied` before the backup stays
/// `applied`. Break run: settle a restored row by the rule of this node, and it settles `failed`.
#[test]
fn a_restore_settles_each_restored_command_at_received_unknown() {
    for crashed in [true, false] {
        let (dir, roots) = adopted_with_zone(ZONE);
        super::witness_commands::a_start(&roots);
        let stop = crashed.then_some(Stop::AfterStepOne);
        assert_eq!(
            run(&roots, command(Kind::Raise), stop).is_ok(),
            !crashed,
            "{crashed}"
        );
        let id = new_audit(&roots, &[]).unwrap();
        let archive = dir.path().join("node.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        restore(&roots, &archive, None, true, "0.1.0").unwrap();
        let settled = match crashed {
            true => AuditState::Unknown,
            false => AuditState::Applied,
        };
        assert_eq!(audit_state(&roots, id), settled, "{crashed}");
    }
}

/// Fill `applied` of the witness of `roots` to `entries`, each settled a day ago, so no prune
/// takes one. The rows go in on a connection of its own to the state file, as a hand edit would
/// write them, since the connection of a part takes no statement with a `WITH`.
fn fill_applied(roots: &Roots, entries: usize) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let lineage = store.file().unwrap().lineage;
    let held = store.open_applied().unwrap();
    assert!(held.is_empty());
    let connection = rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE)).unwrap();
    let count: i64 = connection
        .query_row("SELECT count(*) FROM applied", [], |row| row.get(0))
        .unwrap();
    let missing = i64::try_from(entries).unwrap() - count;
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
             SELECT CAST(printf('%016d', i) AS BLOB), ?2, zeroblob(32), ?3 + i, 'applied', ?3 + i
             FROM n",
            (
                missing,
                lineage.as_slice(),
                state::backup::now().value() - 86_400,
            ),
        )
        .unwrap();
}

/// How many entries `applied` of the witness of `roots` holds.
fn applied_count(roots: &Roots) -> usize {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let count: i64 = store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM applied", [], |row| row.get(0))
        .unwrap();
    usize::try_from(count).unwrap()
}

/// `applied` filled to the 99,000 entries that a restore leaves at most, with 1,000 places held
/// for the commands, and filled to its limit of 100,000: `accept`, `raise` and `reset` are each
/// still taken, and settle `applied`. The full table stays at its limit, because the oldest settled
/// entry gives way to each. The control is the table that a restore leaves, which has its places.
/// Break run: refuse a command where the table is full, in place of the delete of the oldest
/// settled entry, and each command of the full table is refused.
#[test]
fn a_full_applied_still_takes_each_command() {
    for (filled, after) in [
        (state::MAX_RESTORED_APPLIED, state::MAX_RESTORED_APPLIED + 3),
        (state::MAX_APPLIED, state::MAX_APPLIED),
    ] {
        let (_dir, roots) = ready_for(Kind::Accept);
        fill_applied(&roots, filled);
        assert_eq!(applied_count(&roots), filled);
        for kind in [Kind::Accept, Kind::Raise, Kind::Reset] {
            let before = audit_ids(&roots);
            run(&roots, command(kind), None).unwrap_or_else(|error| panic!("{kind:?}: {error}"));
            let id = new_audit(&roots, &before).unwrap();
            assert_eq!(audit_state(&roots, id), AuditState::Applied, "{kind:?}");
            assert_eq!(
                entry_state(&roots, id),
                Some(AppliedState::Applied),
                "{kind:?}"
            );
            assert!(lifted(kind, row(&roots, HOME).as_ref()), "{kind:?}");
        }
        assert_eq!(applied_count(&roots), after, "{filled}");
    }
}
