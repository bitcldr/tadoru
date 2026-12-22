//! `tadoru restore` and the serial witness through the built binary. A restore onto a new machine
//! stops each restored zone until `accept`, and an archive with no copy of a witness, from a build
//! before it, serves at once there. A frozen journal here whose head the rows after the restore
//! pass by too much for one thaw refuses the restore before its mark, and the dry run says so
//! first.

// A restore runs on Linux alone today: elsewhere its setup check refuses every root.
#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::path::Path;
use tadoru_core::UnixSeconds;

#[cfg(debug_assertions)]
use dns_proto::Serial;
use witness::*;

/// The apex of the second zone of these tests, as it goes on the wire.
const ONE: &[u8] = b"\x03one\x04test\x00";

/// A data directory with `lab.test` and `one.test` at 7 that served through one start, and an
/// archive of it with the copy of its witness. Gives the address that the server listened on.
fn backed_up() -> (tempfile::TempDir, std::path::PathBuf, String) {
    let dir = a_zone_at(7);
    a_zone_in(dir.path(), "one-test", "one.test", "", 7);
    let (server, listen) = started(dir.path(), 1);
    assert_eq!(soa(&listen), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    let archive = dir.path().join("backup.tar.gz");
    let backed = command(
        dir.path(),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    (dir, archive, listen)
}

/// `tadoru restore <archive> --yes` onto the data directory `dir`.
fn restored(dir: &Path, archive: &Path) -> std::process::Output {
    command(
        dir,
        &["restore", archive.to_str().expect("a path"), "--yes"],
    )
}

/// The SOA answers of `lab.test` and `one.test`.
fn both(listen: &str) -> [(u8, Option<u32>); 2] {
    [soa(listen), soa_of(listen, ONE)]
}

/// A restore onto an empty data directory, a new machine with no witness of its own, makes one with
/// the mark of a lost history: each restored zone answers SERVFAIL until `accept` with the server
/// stopped, and then serves its serial. Each row of the copy comes in fenced, since the store here
/// is new. The control: an archive with no copy and no mark, as a build before the witness writes,
/// serves at once on a new machine, since its first start starts the history. Break: a store made
/// again with no mark of a lost history.
#[test]
fn a_restore_onto_an_empty_root_stops_each_zone_until_accept() {
    let (_old, archive, listen) = backed_up();
    let new = tempfile::tempdir().expect("a temporary directory");
    let restore = restored(new.path(), &archive);
    assert!(restore.status.success(), "{}", said(&restore));
    assert!(
        said(&restore).contains("this node had no serial witness of its own"),
        "{}",
        said(&restore)
    );
    let rows = listed(new.path());
    assert!(rows.contains("its history was lost at"), "{rows}");
    for apex in ["lab.test.", "one.test."] {
        assert!(
            rows.contains(&format!("{apex}: first 7, serial 7, fenced")),
            "{rows}"
        );
    }
    let (server, _) = started_on(new.path(), 1, Some(&listen));
    assert_eq!(both(&listen), [(2, None); 2], "{}", logged(new.path(), 1));
    stop(server);
    let accepted = command(new.path(), &["zone", "witness", "accept"]);
    assert!(accepted.status.success(), "{}", said(&accepted));
    let (server, _) = started_on(new.path(), 2, Some(&listen));
    assert_eq!(
        both(&listen),
        [(0, Some(7)); 2],
        "{}",
        logged(new.path(), 2)
    );
    stop(server);

    // The control: a state root with one adopted revision and no witness, which a build before it
    // left, with its archive as that build wrote it: the ledger, the stores and the generations,
    // and no copy of the witness. This build refuses a backup of a state root with no state file,
    // and copies the witness wherever its part stands.
    let old = a_zone_at(7);
    a_zone_in(old.path(), "one-test", "one.test", "", 7);
    let decided = |name: &str| config::Decided {
        path: old.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).expect("the roots");
    // The lock of the state root, which the first boot makes.
    drop(state::Owner::take(&roots.state.path).expect("the lock of the state root"));
    state::testing::state_file(&roots.state.path).expect("the state file");
    let adopted = config::ConfigManager::open(&roots)
        .expect("the manager opens")
        .adopt(UnixSeconds::new(100))
        .expect("the first boot adopts")
        .expect("a revision");
    let archive = old.path().join("older.tar.gz");
    let what = state::backup::What {
        state_root: roots.state.path.clone(),
        carry: state::backup::Carry::Everything,
        telemetry: false,
        passphrase: None,
        revision: adopted,
        version: String::from("0.1.0"),
        witness: false,
    };
    let backed = state::backup::write(&what, &archive).expect("the archive of the older build");
    assert!(
        !backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path.starts_with(state::STATE_FILE)),
        "{:?}",
        backed.manifest.entries
    );
    let new = tempfile::tempdir().expect("a temporary directory");
    let restore = restored(new.path(), &archive);
    assert!(restore.status.success(), "{}", said(&restore));
    assert!(
        said(&restore).contains("the next start is a first start"),
        "{}",
        said(&restore)
    );
    let (server, listen) = started(new.path(), 1);
    assert_eq!(
        both(&listen),
        [(0, Some(7)); 2],
        "{}",
        logged(new.path(), 1)
    );
    stop(server);
}

/// Write the row of `lab.test` with its first serial 7 and its last serial `serial` into the
/// witness of `dir`, with the server stopped, as a node whose zone served that far.
#[cfg(debug_assertions)]
fn lab_row_at(dir: &Path, serial: u32) {
    let store = state::testing::witness(&dir.join("state")).expect("the witness opens");
    let mut row = store
        .read_all()
        .expect("the rows read")
        .rows
        .into_iter()
        .find(|row| row.apex == APEX)
        .expect("the row of lab.test");
    row.first = Serial::new(7);
    row.serial = Serial::new(serial);
    store.write_row_as_is(&row).expect("the row is written");
}

/// `lab.test` is frozen here at serial 7, after the backup, and the witness holds 7 plus 2^31 - 1
/// for it, which no thaw frame from 7 passes. The dry run says that `--yes` refuses, and the run
/// with `--yes` refuses with the zone and the thaw before its mark: the pointer, the journal and
/// the config root stay. The control: at 7 plus 2^31 - 2, a thaw passes the row, so the check of
/// the witness takes it, and the restore meets the refusal of a zone frozen here instead. Break: a
/// restore that skips the check of the frozen journals.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_journal_past_the_reach_of_a_thaw_refuses_the_restore() {
    let refusal = "zone lab-test is frozen at serial 7 by its journal here";
    for past in [true, false] {
        let (dir, archive, _) = backed_up();
        let froze = command(dir.path(), &["zone", "freeze", "lab-test"]);
        assert!(froze.status.success(), "{}", said(&froze));
        lab_row_at(dir.path(), 7 + (1 << 31) - if past { 1 } else { 2 });
        let journal = dir.path().join("state/zones/lab-test/updates.jnl");
        let kept = (
            revision(dir.path()),
            std::fs::read(&journal).expect("the frozen journal"),
            std::fs::read(dir.path().join("config/zones/lab-test/records.zone"))
                .expect("the records"),
        );

        let previewed = command(dir.path(), &["restore", archive.to_str().expect("a path")]);
        assert!(previewed.status.success(), "{}", said(&previewed));
        assert_eq!(
            said(&previewed).contains(&format!("with --yes, this restore is refused: {refusal}")),
            past,
            "{}",
            said(&previewed)
        );
        let refused = restored(dir.path(), &archive);
        assert!(!refused.status.success(), "{}", said(&refused));
        assert_eq!(said(&refused).contains(refusal), past, "{}", said(&refused));
        if !past {
            assert!(
                said(&refused).contains("thaw it first with tadoru zone thaw lab-test"),
                "{}",
                said(&refused)
            );
        }
        assert!(!state::backup::unfinished(&dir.path().join("state")));
        assert_eq!(
            (
                revision(dir.path()),
                std::fs::read(&journal).expect("the frozen journal"),
                std::fs::read(dir.path().join("config/zones/lab-test/records.zone"))
                    .expect("the records"),
            ),
            kept
        );
    }
}
