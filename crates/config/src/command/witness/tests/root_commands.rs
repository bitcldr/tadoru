//! The commands of the witness at the local root, with the server stopped: `accept` and `raise`
//! read its copy on the disk as the next start reads it, `reset .` deletes its row and its copy,
//! `list` names the serial of its copy, and the preview of a restore names it.

use dns_proto::Serial;
use zone_store::secondary_copies::{checked_path, path};

use super::commands::{listed, stopped};
use super::copies::*;
use super::root_loads::*;
use super::root_starts::*;
use super::*;
use crate::command::witness::RestoreJudgment;

/// The local root with its copy at serial 5 taken at a start, so its row holds 5, with no server
/// running.
fn rooted_copy() -> tempfile::TempDir {
    let dir = root_dir();
    let copy = verified_root(5, "");
    root_left(
        &state_root(&dir),
        &copy,
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    drop(start_root(&dir, NOW + 100));
    dir
}

/// Delete the witness of `dir`, and start at `now`: the start makes it again with the mark of a
/// lost history.
fn lose_root(dir: &tempfile::TempDir, now: i64) {
    state::testing::witness_dropped(&state_root(dir)).unwrap();
    drop(start_root(dir, now));
}

/// The row of `.` in the witness of `dir`.
fn root_row_of(dir: &tempfile::TempDir) -> Option<WitnessRow> {
    row(&rows_of(dir), ".").cloned()
}

/// What `accept` says of the local root, where it left it out.
fn root_left_out(accepted: &crate::command::witness::WitnessAccepted) -> Option<String> {
    accepted
        .left_out
        .iter()
        .find(|(id, _)| id == &root_id())
        .map(|(_, why)| why.clone())
}

fn accept(dir: &tempfile::TempDir, now: i64) -> crate::command::witness::WitnessAccepted {
    stopped(dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(now))
        .unwrap()
}

/// After a lost witness, the start takes no copy of the root, and `accept` writes the row of `.`
/// at the serial and the witness digest of the copy on the disk, so the next start takes it. A
/// local root with no copy is left out with the words of a `raise`. Break: the local root left out
/// of the copies that a command reads.
#[test]
fn accept_after_a_lost_witness_takes_the_copy_of_the_root() {
    let dir = rooted_copy();
    lose_root(&dir, NOW + 200);
    let (manager, live) = start_root(&dir, NOW + 210);
    assert!(live.local_root().copy().is_none());
    drop(manager);
    let accepted = accept(&dir, NOW + 300);
    assert_eq!(root_left_out(&accepted), None, "{:?}", accepted.left_out);
    let row = root_row_of(&dir).expect("the row of the root");
    assert_eq!((row.first, row.serial), (Serial::new(5), Serial::new(5)));
    assert_eq!(row.digest, Some(verified_root(5, "").digest().octets()));
    let (manager, live) = start_root(&dir, NOW + 400);
    assert_eq!(live.local_root().copy().unwrap().serial(), Serial::new(5));
    drop(manager);

    std::fs::remove_file(path(&state_root(&dir), &root_id())).unwrap();
    lose_root(&dir, NOW + 500);
    let accepted = accept(&dir, NOW + 600);
    let why = root_left_out(&accepted).expect("the local root is left out");
    assert!(
        why.starts_with("secondary zone root holds no copy on the disk")
            && why.contains("`tadoru zone witness raise . <serial> --max-expire <seconds>`")
            && why.contains("`dig soa @192.0.2.53 .`"),
        "{why}"
    );
}

/// `raise .` writes the row of the root at the serial with the expire of the copy, and `reset .`
/// forgets the row and deletes the copy and its check, so the next start takes no copy. Break: the
/// reset finds the secondaries alone at an apex.
#[test]
fn raise_of_the_root_and_reset_of_the_root() {
    let dir = rooted_copy();
    let raised = stopped(&dir).witness().raise_witness(
        ".",
        Serial::new(9),
        None,
        None,
        "uid:1000",
        UnixSeconds::new(NOW + 200),
    );
    assert!(raised.is_ok(), "{raised:?}");
    assert_eq!(root_row_of(&dir).unwrap().serial, Serial::new(9));
    let reset = stopped(&dir)
        .witness()
        .reset_witness(".", "uid:1000", UnixSeconds::new(NOW + 300));
    assert!(reset.is_ok(), "{reset:?}");
    assert!(root_row_of(&dir).is_none());
    let state_root = state_root(&dir);
    assert!(!path(&state_root, &root_id()).exists());
    assert!(!checked_path(&state_root, &root_id()).exists());
    let (_manager, live) = start_root(&dir, NOW + 400);
    assert!(live.local_root().copy().is_none());
}

/// `list` names the serial of the copy of the root beside the row of `.`. Break: the kind of a
/// local root left out of the zones whose copy `list` reads.
#[test]
fn list_names_the_serial_of_the_copy_of_the_root() {
    let dir = rooted_copy();
    let lines = listed(&dir).unwrap().lines();
    let line = lines
        .iter()
        .find(|line| line.starts_with(".:"))
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert!(
        line.contains(", secondary zone root, its copy holds serial 5"),
        "{line}"
    );
}

/// A copy of the root whose ZONEMD digest fails is no copy for a command, as for the start: after
/// a lost witness, `accept` leaves the local root out with the move aside that the next start
/// makes, and moves no file. Break: the command reads the copy with no verification.
#[test]
fn a_copy_of_the_root_that_fails_its_digest_is_no_copy_for_a_command() {
    let dir = rooted_copy();
    lose_root(&dir, NOW + 200);
    root_left(
        &state_root(&dir),
        &broken_root(6),
        (NOW, NOW + i64::from(WEEK)),
        VERIFIED,
    );
    let accepted = accept(&dir, NOW + 300);
    let why = root_left_out(&accepted).expect("the broken copy is left out");
    assert!(
        why.contains("holds a copy at serial 6 that fails its ZONEMD verification")
            && why.contains("secondary.zone.damaged"),
        "{why}"
    );
    assert!(root_row_of(&dir).is_none());
    assert!(path(&state_root(&dir), &root_id()).exists());
}

/// The preview of a restore names the local root of the revision that it puts back: the walk asks
/// the root servers until it transfers again. Break: the lines of a restore read the secondaries
/// alone.
#[test]
fn the_preview_of_a_restore_names_the_local_root() {
    let dir = root_dir();
    let manager = stopped(&dir);
    let revision = manager.generations.current().unwrap().unwrap();
    let restored = manager.snapshot_of(revision).unwrap();
    let lines: Vec<String> = RestoreJudgment::transfers_again(&restored)
        .iter()
        .map(RestoreJudgment::line)
        .collect();
    assert_eq!(
        lines,
        [
            "zone root (.) is a local root. An archive holds no copy, so where the server walks \
             from the root, the walk asks the root servers until it transfers again"
        ]
    );
}
