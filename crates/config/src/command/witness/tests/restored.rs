//! The revision of a restore over the merged rows of the serial witness, and the judgments of its
//! preview.

use std::path::Path;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::{SerialWitness, WitnessWrite};

use super::*;
use crate::command::witness::{
    RestoreOutcome, WitnessPreflight, WitnessRestore, restore_judgments,
};
use crate::command::{ChangeOrigin, Command, CommandId};

/// What a backup of a node holds for these tests: its generations, its ledger, and the copy of its
/// witness under `parts/` where it has one.
struct Archive {
    dir: tempfile::TempDir,
}

impl Archive {
    fn copy(&self) -> Option<SerialWitness> {
        let at = self
            .dir
            .path()
            .join("parts")
            .join(state::state_file::WITNESS_ENTRY_NAME);
        at.exists().then(|| {
            let opened = tempfile::Builder::new()
                .prefix("opened")
                .tempdir_in(self.dir.path())
                .unwrap()
                .keep();
            SerialWitness::open_copy(&at, &opened).unwrap()
        })
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        match entry.file_type().unwrap().is_dir() {
            true => copy_tree(&entry.path(), &target),
            false => drop(std::fs::copy(entry.path(), target).unwrap()),
        }
    }
}

/// A backup of the node `dir`, with the server stopped.
fn backed_up(dir: &tempfile::TempDir) -> Archive {
    let archive = tempfile::tempdir().unwrap();
    copy_tree(
        &state_root(dir).join("generations"),
        &archive.path().join("generations"),
    );
    drop(
        state::state_file::first_snapshot(&state_root(dir), &archive.path().join("parts")).unwrap(),
    );
    drop(
        state::state_file::witness_snapshot(&state_root(dir), &archive.path().join("parts"))
            .unwrap(),
    );
    Archive { dir: archive }
}

/// A restore of `archive` onto the node `dir` at `now`, in the order of `tadoru restore`: the
/// preflight against a staged copy of the ledger of the archive, the files in place, the build of
/// the state file with the merge, and the revision with the witness held where a store stands. It
/// gives the preflight and the revision that the restore recorded, or `None` where the archive
/// holds the running one, and the judgments of the preview of the revision of the archive.
fn restored(
    dir: &tempfile::TempDir,
    archive: &Archive,
    now: i64,
) -> (
    WitnessPreflight,
    Option<u64>,
    Vec<crate::command::witness::RestoreJudgment>,
) {
    let copy = archive.copy();
    let staged_dir = tempfile::tempdir().unwrap();
    let staged = ControlStore::open_copy(
        &archive
            .path("parts")
            .join(state::state_file::LEDGER_ENTRY_NAME),
        staged_dir.path(),
    )
    .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let preflight = {
        let control = ControlStore::open(&state_root(dir)).unwrap();
        WitnessRestore {
            signing: crate::command::witness::tests::RESTORE,
            state_root: &state_root(dir),
            ledger: &control,
            copy: copy.as_ref(),
            now: UnixSeconds::new(now),
        }
        .preflight(&staged, false, scratch.path())
        .unwrap()
    };
    std::fs::remove_dir_all(state_root(dir).join("generations")).unwrap();
    copy_tree(
        &archive.path("generations"),
        &state_root(dir).join("generations"),
    );
    // The build of the state file with the staged ledger, with what the preflight wrote into it,
    // and the witness as the preflight decided it, in place of the file here.
    drop(staged);
    super::restores::built(
        dir,
        staged_dir.path(),
        copy.as_ref(),
        now,
        preflight.decision(UnixSeconds::new(now)),
    );
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let put_back = manager.generations.current().unwrap().unwrap();
    let judged = restore_judgments(
        &manager.snapshot_of(put_back).unwrap(),
        &preflight,
        UnixSeconds::new(now),
    );
    if matches!(
        SerialWitness::look(&state_root(dir)),
        Ok(state::WitnessLook::Store { .. })
    ) {
        manager
            .witness()
            .open_witness(UnixSeconds::new(now))
            .unwrap();
    }
    let command = Command {
        id: CommandId::new(format!("restore:{now}")).unwrap(),
        origin: ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Adopt,
    };
    let revision = match manager.submit(command, UnixSeconds::new(now)) {
        Ok(applied) => Some(applied.revision),
        Err(CommandError::AlreadyApplied(_)) => None,
        Err(error) => panic!("{error}"),
    };
    (preflight, revision.map(Revision::value), judged)
}

impl Archive {
    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }
}

/// A node that serves `lab.test` at serial 100 from its files, after a start of the witness.
fn lab_node() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    add_zone(&manager, "lab", 100, NOW + 1);
    drop(manager);
    dir
}

/// A hand edit of `lab.test` to serial `serial` with the address `address`, through a start.
fn edited(dir: &tempfile::TempDir, serial: u32, address: &str, now: i64) {
    let (manager, _live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    generation(
        &manager,
        &format!("edit-lab-{now}"),
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/lab-test/records.zone"),
            content: format!(
                "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. ({serial} 3600 600 604800 300)\n\
                 @ IN NS ns.lab.test.\nns IN A {address}\n"
            ),
        },
        now,
    );
    drop(manager);
}

/// The serial that `lab.test` serves after a start of `dir` at `now`, and its stop.
fn lab_after_a_start(dir: &tempfile::TempDir, now: i64) -> (u32, Option<String>) {
    let (manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    let stop = stop_in(&live, "lab-test").unwrap();
    let serial = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "lab-test")
        .map(|zone| zone.soa().serial)
        .unwrap();
    drop(manager);
    (serial.value(), stop)
}

/// The serial of `lab.test` in the text of `revision`.
fn lab_in(dir: &tempfile::TempDir, revision: u64) -> u32 {
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let snapshot = manager.snapshot_of(Revision::new(revision)).unwrap();
    (snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "lab-test")
        .map(|zone| zone.soa().serial)
        .unwrap())
    .value()
}

/// A restore of a zone that moved on since its backup, in `config`: a zone backed up at 100 serves
/// 105, and the archive is restored on the same node. The revision of the restore holds 106 in its
/// text, the preview said so, and a start serves 106 with no journal. The control: with no change
/// since the backup, nothing moves and the zone serves 100. Break: record the revision with no
/// witness held, and its text stays at 100.
#[test]
fn a_zone_restored_on_its_node_serves_past_what_it_served_at_once() {
    for changed in [true, false] {
        let dir = lab_node();
        let archive = backed_up(&dir);
        if changed {
            edited(&dir, 105, "192.0.2.8", NOW + 10);
        }
        let (_, revision, judged) = restored(&dir, &archive, NOW + 20);
        let (serial, stop) = lab_after_a_start(&dir, NOW + 30);
        assert_eq!(stop, None, "changed {changed}");
        assert!(
            !state_root(&dir).join("zones/lab-test/updates.jnl").exists(),
            "changed {changed}"
        );
        match changed {
            true => {
                assert_eq!(lab_in(&dir, revision.unwrap()), 106);
                assert_eq!(serial, 106);
                let moves: Vec<_> = judged
                    .iter()
                    .filter(|judged| judged.zone.as_str() == "lab-test")
                    .map(|judged| judged.outcome.clone())
                    .collect();
                assert_eq!(
                    moves,
                    [RestoreOutcome::Moves {
                        from: Serial::new(100),
                        to: Serial::new(106),
                        past: Serial::new(105)
                    }]
                );
                assert!(judged[0].line().contains("moves from 100 to 106"));
            }
            false => {
                assert_eq!(serial, 100);
                assert_eq!(judged, []);
            }
        }
    }
}

/// Two served rows with one F and one W and other digests: the merge keeps the digest of this
/// node, so the restored text, whose records are not the ones this node served at W, moves past
/// W. A row with no digest, as `raise` writes it, moves the restored zone past W too. The control:
/// the row of this node with the digest of the restored text serves the zone at W.
#[test]
fn only_the_content_that_this_node_served_at_w_serves_at_w() {
    for case in ["same", "other", "none"] {
        let dir = lab_node();
        let archive = backed_up(&dir);
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
        let digest = match case {
            "same" => held.digest,
            "other" => Some([9; 32]),
            _ => None,
        };
        store
            .write_row_as_is(&WitnessRow { digest, ..held })
            .unwrap();
        drop(store);
        let (preflight, _, judged) = restored(&dir, &archive, NOW + 20);
        assert_eq!(
            preflight
                .rows
                .get(&wire("lab.test"))
                .unwrap()
                .content
                .digest,
            digest,
            "{case}"
        );
        let (serial, stop) = lab_after_a_start(&dir, NOW + 30);
        assert_eq!(stop, None, "{case}");
        let expected = match case {
            "same" => 100,
            _ => 101,
        };
        assert_eq!(serial, expected, "{case}");
        let moved: Vec<_> = judged.iter().map(|judged| judged.outcome.clone()).collect();
        match case {
            "same" => assert_eq!(moved, [], "{case}"),
            _ => assert_eq!(
                moved,
                [RestoreOutcome::Moves {
                    from: Serial::new(100),
                    to: Serial::new(101),
                    past: Serial::new(100)
                }],
                "{case}"
            ),
        }
    }
}

/// An archive restored onto a node with no witness of its own fences each restored zone. A second,
/// newer archive of the old node restored before `accept` leaves it stopped. The control: after
/// `accept`, an archive taken on this node restores, and the zone serves.
#[test]
fn a_newer_archive_before_accept_leaves_each_zone_stopped() {
    let origin = lab_node();
    let older = backed_up(&origin);
    edited(&origin, 101, "192.0.2.9", NOW + 5);
    let newer = backed_up(&origin);

    let (dir, manager, _live) = serving();
    drop(manager);
    let (_, _, judged) = restored(&dir, &older, NOW + 10);
    assert!(
        judged.iter().any(|judged| judged.zone.as_str() == "lab-test"
            && matches!(&judged.outcome, RestoreOutcome::Stops(reason) if reason.starts_with("witness-fenced: "))),
        "{judged:?}"
    );
    let (_, stop) = lab_after_a_start(&dir, NOW + 11);
    assert!(stop.unwrap().starts_with("witness-fenced: "));
    restored(&dir, &newer, NOW + 20);
    let (_, stop) = lab_after_a_start(&dir, NOW + 21);
    assert!(stop.unwrap().starts_with("witness-fenced: "));

    ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 30))
        .unwrap();
    let (serial, stop) = lab_after_a_start(&dir, NOW + 31);
    assert_eq!((serial, stop), (101, None));
    let own = backed_up(&dir);
    restored(&dir, &own, NOW + 40);
    assert_eq!(lab_after_a_start(&dir, NOW + 41).1, None);
}

/// A lost witness, then a restore with a served row of an apex that has no row here: the row comes
/// in fenced, and the zone stops until `accept`. The control: with no loss, a row of the same
/// lineage for an apex with no row comes in served, and the zone serves.
#[test]
fn a_lost_witness_fences_a_served_row_of_an_archive() {
    for lost in [true, false] {
        let dir = lab_node();
        let archive = backed_up(&dir);
        forget_by_hand(&dir, "lab.test");
        if lost {
            state::testing::witness_dropped(&state_root(&dir)).unwrap();
        }
        restored(&dir, &archive, NOW + 20);
        let state = row(&rows_of(&dir), "lab.test").unwrap().state;
        let (_, stop) = lab_after_a_start(&dir, NOW + 30);
        match lost {
            true => {
                assert_eq!(state, WitnessState::Fenced);
                assert!(stop.unwrap().starts_with("witness-fenced: "));
                ConfigManager::open(&roots_of(&dir))
                    .unwrap()
                    .witness()
                    .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 40))
                    .unwrap();
                assert_eq!(lab_after_a_start(&dir, NOW + 41).1, None);
            }
            false => {
                assert_eq!(state, WitnessState::Served);
                assert_eq!(stop, None);
            }
        }
    }
}

/// Delete the row of `apex` from the witness of `dir` by hand, as a test of a node that never
/// served it.
fn forget_by_hand(dir: &tempfile::TempDir, apex: &str) {
    let connection = rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE)).unwrap();
    connection
        .execute(
            "DELETE FROM witness WHERE apex = ?1",
            rusqlite::params![wire(apex)],
        )
        .unwrap();
}

/// The state root of a node, as its first start leaves it, and that of another node of the same lineage,
/// each with a serial witness that has no row. A case of a sweep opens copies of them, because the make
/// of a state file takes most of the time of a case.
struct Lineage {
    here: tempfile::TempDir,
    there: tempfile::TempDir,
}

impl Lineage {
    fn new() -> Self {
        let here = tempfile::tempdir().unwrap();
        let there = tempfile::tempdir().unwrap();
        let store = state::testing::witness(here.path()).unwrap();
        let lineage = store.file().unwrap().lineage;
        drop(store);
        drop(state::testing::witness(there.path()).unwrap());
        rusqlite::Connection::open(there.path().join(state::STATE_FILE))
            .unwrap()
            .execute(
                "UPDATE store SET lineage = ?1",
                rusqlite::params![lineage.as_slice()],
            )
            .unwrap();
        Self { here, there }
    }
}

/// A copy of the state root `of`, in a directory of its own.
fn copy_of_root(of: &tempfile::TempDir) -> tempfile::TempDir {
    let copy = tempfile::tempdir().unwrap();
    copy_tree(of.path(), copy.path());
    copy
}

/// The rows after a restore never lower a row of this node: for a seeded sample of rows here and
/// rows of a copy of the same lineage, the row that the preflight gives for the revision holds a W
/// at or ahead of the W here, and at an equal W the digest here. The judgment of a candidate
/// against such a row never serves behind W or at W with other records. The cases share the lineage of
/// the two nodes and nothing else. Break: give the row of the copy in place of the merged row, and the
/// cases with W here ahead fail.
#[test]
fn the_rows_of_a_restore_never_lower_a_row_of_this_node() {
    let mut seed: u64 = 0x5eed_17c0;
    let mut next = |bound: u32| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(seed >> 33).unwrap() % bound
    };
    let mut ahead_here = 0;
    let made = Lineage::new();
    for case in 0..200 {
        let first = next(1000);
        let here_w = first + next(50);
        let there_w = first + next(50);
        let here_digest = [u8::try_from(next(3)).unwrap(); 32];
        let there_digest = [u8::try_from(next(3)).unwrap(); 32];
        ahead_here += usize::from(here_w > there_w);
        let here = copy_of_root(&made.here);
        let local = state::testing::witness(here.path()).unwrap();
        let held = |serial: u32, digest: [u8; 32]| WitnessRow {
            apex: wire("lab.test"),
            first: Serial::new(first),
            serial: Serial::new(serial),
            digest: Some(digest),
            digest_version: 1,
            state: WitnessState::Served,
            zone_id: None,
            served_at: UnixSeconds::new(NOW),
            max_expire: Some(604_800),
            spent_at: None,
        };
        local
            .record(&[WitnessWrite::Import(held(here_w, here_digest))])
            .unwrap();
        drop(local);
        let there = copy_of_root(&made.there);
        let copy = state::testing::witness(there.path()).unwrap();
        copy.record(&[WitnessWrite::Import(held(there_w, there_digest))])
            .unwrap();
        let ledger_dir = copy_of_root(&made.here);
        let ledger = ControlStore::open(ledger_dir.path()).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let preflight = WitnessRestore {
            signing: crate::command::witness::tests::RESTORE,
            state_root: here.path(),
            ledger: &ledger,
            copy: Some(&copy),
            now: UnixSeconds::new(NOW),
        }
        .preflight(&ledger, false, scratch.path())
        .unwrap();
        let after = preflight.rows.get(&wire("lab.test")).unwrap().content;
        assert!(
            after.serial == here_w || after.serial.is_ahead_of(Serial::new(here_w)),
            "case {case}: {after:?} below {here_w}"
        );
        if after.serial == here_w {
            assert_eq!(after.digest, Some(here_digest), "case {case}");
        }
        assert_eq!(after.state, WitnessState::Served, "case {case}");
    }
    assert!(ahead_here > 20, "{ahead_here}");
}

/// A zone made again at a fenced apex, under another id, after its zone was deleted, stays stopped
/// until `accept`: the fence is the row of the apex. The control: on the node that served the
/// apex, the same zone made again serves.
#[test]
fn a_zone_made_again_at_a_fenced_apex_stays_stopped_until_accept() {
    let origin = lab_node();
    let archive = backed_up(&origin);
    for own in [false, true] {
        let dir = match own {
            true => lab_node(),
            false => {
                let (dir, manager, _live) = serving();
                drop(manager);
                restored(&dir, &archive, NOW + 10);
                dir
            }
        };
        let (manager, live, _witness, replayed) = started(&dir, NOW + 20, |_| {});
        replayed.unwrap();
        let file = |name: &str| std::path::PathBuf::from(format!("zones/lab-test/{name}"));
        let again = |name: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/again-test/{name}")),
            content,
        };
        generation(
            &manager,
            "make-lab-again",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: file("zone.toml"),
                },
                Payload::DeleteFile {
                    path: file("records.zone"),
                },
                again(
                    "zone.toml",
                    String::from("name = \"lab.test\"\nkind = \"primary\"\n"),
                ),
                again(
                    "records.zone",
                    String::from(
                        "$TTL 300\n@ IN SOA ns.lab.test. admin.lab.test. (100 3600 600 604800 \
                         300)\n@ IN NS ns.lab.test.\nns IN A 192.0.2.7\n",
                    ),
                ),
            ]),
            NOW + 21,
        );
        let stop = stop_in(&live, "again-test").unwrap();
        drop(manager);
        if own {
            assert_eq!(stop, None);
            continue;
        }
        assert!(stop.unwrap().starts_with("witness-fenced: "));
        ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 30))
            .unwrap();
        let (manager, live, _witness, replayed) = started(&dir, NOW + 40, |_| {});
        replayed.unwrap();
        assert_eq!(stop_in(&live, "again-test"), Some(None));
        drop(manager);
    }
}

/// An archive with a quarantine row restores it, and a quarantine row here with a later deadline
/// stays. The control: a node with no quarantine row of the apex takes the row of the
/// archive.
#[test]
fn a_restore_keeps_the_later_whole_zone_time_of_each_apex() {
    let until = |dir: &tempfile::TempDir| {
        rows_of(dir)
            .quarantine
            .iter()
            .find(|row| row.apex == wire("lab.test"))
            .map(|row| row.until)
    };
    let dir = lab_node();
    edited(&dir, 105, "192.0.2.8", NOW + 5);
    ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .witness()
        .reset_witness("lab.test", "uid:1000", UnixSeconds::new(NOW + 10))
        .unwrap();
    let archived = until(&dir).unwrap();
    let archive = backed_up(&dir);
    edited(&dir, 110, "192.0.2.9", NOW + 400);
    ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .witness()
        .reset_witness("lab.test", "uid:1000", UnixSeconds::new(NOW + 500))
        .unwrap();
    let later = until(&dir).unwrap();
    assert!(later > archived, "{later} {archived}");
    restored(&dir, &archive, NOW + 600);
    assert_eq!(until(&dir), Some(later));

    let (other, manager, _live) = serving();
    drop(manager);
    restored(&other, &archive, NOW + 600);
    assert_eq!(until(&other), Some(archived));
}

/// A row with the mark of a spent history: the preview says that the zone stops with
/// `witness-bound` and names the reset, and the start after the restore stops it with the same
/// reason. The control: the same row with no mark gives no line, and the zone serves. Break: give
/// the mark a note and no stop, as a build before the stop of a spent history did, and the preview
/// says that the zone serves while the start stops it.
#[test]
fn the_preview_names_a_row_with_the_mark_of_a_spent_history() {
    for spent in [true, false] {
        let dir = lab_node();
        let archive = backed_up(&dir);
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let held = row(&store.read_all().unwrap(), "lab.test").unwrap().clone();
        store
            .write_row_as_is(&WitnessRow {
                spent_at: spent.then_some(UnixSeconds::new(NOW + 5)),
                ..held
            })
            .unwrap();
        drop(store);
        let (preflight, _, judged) = restored(&dir, &archive, NOW + 20);
        assert_eq!(
            preflight.rows.get(&wire("lab.test")).unwrap().spent_at,
            spent.then_some(UnixSeconds::new(NOW + 5))
        );
        let lab: Vec<_> = judged
            .iter()
            .filter(|judged| judged.zone.as_str() == "lab-test")
            .map(|judged| judged.outcome.clone())
            .collect();
        let (serial, stop) = lab_after_a_start(&dir, NOW + 30);
        assert_eq!(serial, 100, "spent {spent}");
        match spent {
            false => {
                assert_eq!(lab, []);
                assert_eq!(stop, None);
            }
            true => {
                let [RestoreOutcome::Stops(reason)] = lab.as_slice() else {
                    panic!("one stop, not {lab:?}");
                };
                assert!(reason.starts_with("witness-bound: "), "{reason}");
                assert!(reason.contains("spent at serial 100"), "{reason}");
                assert!(
                    reason.contains("tadoru zone witness reset lab.test"),
                    "{reason}"
                );
                assert_eq!(stop.as_ref(), Some(reason), "the start gives the same stop");
            }
        }
    }
}
