//! The recovered answer of a change of records is the live answer byte for byte: two copies of one
//! root, before the change, start it under one command id. In one it lands. In the other its
//! landing crashes right after its frame, and the start after the crash stores the answer that the
//! landing gave.

use super::pending::{cut_at, remade, row};
use super::{answer, id};
use crate::command::ConfigManager;
use crate::command::journal::record_submit::tests::submission;
use crate::command::journal::record_submit::{CRASH_AFTER, LandStep, RecordChangeAnswer};
use crate::command::journal::updates::Head;
use crate::command::journal::updates::tests::{
    add, command as update, restarted, restarted_recovered, serving,
};
use tadoru_core::UnixSeconds;

/// The random part of the command id that both copies draw.
const DRAWN: [u8; 16] = [0x5a; 16];

/// When a landing of the tests of this file lands.
const NOW: i64 = 600;

/// A copy of the directory `from` in a new directory, file by file.
pub(super) fn copied(from: &tempfile::TempDir) -> tempfile::TempDir {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = to.join(entry.file_name());
            match entry.file_type().unwrap().is_dir() {
                true => copy(&path, &target),
                false => {
                    std::fs::copy(&path, &target).unwrap();
                }
            }
        }
    }
    let to = tempfile::tempdir().unwrap();
    copy(from.path(), to.path());
    to
}

/// The journal of example-test before the change, in each root of the twin test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Before {
    /// The first journal, after one update.
    First,
    /// A cut of the first journal at 1, whose header names the replacement.
    ACut,
    /// A journal whose prune raised its base to 5, with its base checksum.
    Pruned,
    /// A journal that a remake made, which names no frame before it.
    Remade,
}

/// A root that serves example-test with the journal of `before`, with the server stopped.
fn root_before(before: Before) -> tempfile::TempDir {
    if before == Before::Pruned {
        let (dir, manager, _live, _journal) =
            crate::command::journal::updates::tests::due_for_a_prune();
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
        let ran = manager
            .zones()
            .run_one_due_prune(std::time::Instant::now(), false);
        crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
        assert!(
            matches!(
                ran,
                Some((_, Ok(crate::command::Pruned::Done { base: 5, .. })))
            ),
            "{ran:?}"
        );
        return dir;
    }
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    drop(manager);
    match before {
        Before::ACut => cut_at(&dir, 1),
        Before::Remade => remade(&dir),
        Before::First | Before::Pruned => {}
    }
    dir
}

/// What a client of the change of `key` gets: the status, the ETag and the body.
type Answer = (u16, Option<String>, Vec<u8>);

/// The answer that a repeat of `key` gets from `manager`, as the ledger stores it.
fn stored(manager: &ConfigManager, key: &str, now: i64) -> Answer {
    let sent = submission("example-test", key, None, "op");
    match answer(manager, &sent, now) {
        RecordChangeAnswer::Stored(stored) => (stored.status, stored.etag, stored.body),
        other => panic!("a stored answer: {other:?}"),
    }
}

/// The version that the row of `key` keeps, where it settled `applied`.
fn kept_version(manager: &ConfigManager, key: &str) -> Option<[u8; 16]> {
    let sent = submission("example-test", key, None, "op");
    match row(manager, &sent.key()).result() {
        state::RecordResult::Settled {
            settled: state::RecordSettled::Applied { version, .. },
            ..
        } => version.map(|version| version.octets()),
        other => panic!("{other:?}"),
    }
}

/// The change of `key` landed in the root `dir`, with the answer that the landing gave and the
/// version that its row keeps.
fn landed_in(dir: &tempfile::TempDir, key: &str) -> (Answer, Option<[u8; 16]>) {
    let (manager, _live, _replayed) = restarted(dir);
    let sent = submission("example-test", key, None, "op");
    let RecordChangeAnswer::Stored(landed) = answer(&manager, &sent, NOW) else {
        panic!("a landing");
    };
    assert_eq!(landed.status, 200);
    let version = kept_version(&manager, key);
    ((landed.status, landed.etag, landed.body), version)
}

/// The change of `key` in the root `dir`, whose landing crashed right after its whole frame. Gives
/// its place.
fn crashed_in(dir: &tempfile::TempDir, key: &str) -> u64 {
    let (manager, _live, _replayed) = restarted(dir);
    let sent = submission("example-test", key, None, "op");
    CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Append)));
    answer(&manager, &sent, NOW);
    match row(&manager, &sent.key()).result() {
        state::RecordResult::Pending { place, .. } => place.place().sequence,
        other => panic!("{other:?}"),
    }
}

/// The answer that a start stores for the change of `key` after a restart of `dir`, which serves
/// the zone with nothing stopped and its head at the journal, and the version of its row.
fn recovered(dir: &tempfile::TempDir, key: &str) -> (Answer, Option<[u8; 16]>) {
    let (manager, _live, replayed, _recovered) = restarted_recovered(dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(
        matches!(manager.head(&id()), Some(Head::At { .. })),
        "{:?}",
        manager.head(&id())
    );
    let version = kept_version(&manager, key);
    (stored(&manager, key, NOW + 100), version)
}

/// The answer that a start stores after a crash is the answer that the landing gave in a copy of
/// the same root, under the same command id, compared as bytes: the version in the row, the status,
/// the ETag and the body. It holds without a cut and with a cut at the place, which gives the
/// journal a new identity, for each journal before the change: the first, a cut whose header names
/// its replacement, one whose prune raised the base, and one that a remake made. A second start of
/// the same root stops nothing, keeps the answer, and sets the head at the journal.
#[test]
fn the_recovered_answer_is_the_live_answer() {
    state::control::testing::draw_record_ids(Some(DRAWN));
    for before in [Before::First, Before::ACut, Before::Pruned, Before::Remade] {
        let base = root_before(before);
        let live_root = copied(&base);
        let (live, live_version) = landed_in(&live_root, "k1");
        assert!(live_version.is_some(), "{before:?}");
        assert_eq!(
            stored(&restarted(&live_root).0, "k1", NOW + 100),
            live,
            "{before:?}"
        );
        for cut in [false, true] {
            let case = format!("{before:?}, a cut at the place: {cut}");
            let root = copied(&base);
            let place = crashed_in(&root, "k1");
            if cut {
                cut_at(&root, place);
            }
            for start in ["the first start", "a second start"] {
                let (answer, version) = recovered(&root, "k1");
                assert_eq!(version, live_version, "{case}, {start}");
                assert_eq!(answer, live, "{case}, {start}");
            }
        }
    }
    state::control::testing::draw_record_ids(None);
}
