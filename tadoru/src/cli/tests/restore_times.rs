//! The times of records over a backup and a restore: a backup does not copy `state.sqlite`, which
//! holds them, and a restore puts a new state file with no time in its place, after every other
//! file, at each run.

use std::os::unix::fs::MetadataExt as _;

use state::publish::FILE;
use state::state_file::StateFilePlan;
use state::{Switch, Timed, TimesFound, TimesHead, TimesPoint, TimesStart, TimesWrite};

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};
use crate::cli::restore_lines::deletion_lines;

/// The name that the state file of the node goes aside to, where a restore publishes its build.
const REPLACED: &str = "state.sqlite.replaced";

/// The paths of the state file and its side files under `root`.
fn names(root: &Path) -> [PathBuf; 4] {
    [
        root.join(FILE),
        root.join(format!("{FILE}-wal")),
        root.join(format!("{FILE}-shm")),
        root.join(format!("{FILE}-journal")),
    ]
}

/// What the check of a restore before its mark finds of the times under `root`, held open as a
/// restore holds it, for an archive whose accounts stay sealed, as each archive here does that a
/// restore with no passphrase reads: the accounts of the node stay.
fn planned(root: &Path) -> Result<state::state_file::Planned, state::state_file::StateFileError> {
    state::testing::restore_plan(
        &state::backup::PinnedRoot::open(root).unwrap(),
        false,
        state::state_file::RestoreWitness::Kept,
    )
}

/// The part of the times under `root`, opened as a start opens it.
fn started(root: &Path) -> TimesStart {
    state::state_file::open_at_start(root, &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
}

/// The state file under `root` with two rows of zone `home`, and beside it a `-wal` that holds
/// those rows and a `-shm`, as a server stopped with the part open leaves them.
fn seeded(root: &Path) {
    let [_, wal, shm, _] = names(root);
    let store = started(root).store;
    let rows = [
        (
            [1; 32],
            Timed::new(300, Switch::On, UnixSeconds::new(1_700_000_000)).unwrap(),
        ),
        (
            [2; 32],
            Timed::new(60, Switch::Off, UnixSeconds::new(1_700_000_100)).unwrap(),
        ),
    ];
    let point = TimesPoint {
        version: [7; 16],
        revision: Revision::new(1),
        record: [8; 32],
        files: [9; 32],
        head: TimesHead::Files,
    };
    store
        .write("home", TimesWrite::Whole { rows: &rows }, &point)
        .unwrap();
    let (log, shared) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    assert!(!log.is_empty());
    drop(store);
    // The close checkpoints the log and deletes both side files, so they are put back.
    std::fs::write(&wal, &log).unwrap();
    std::fs::write(&shm, &shared).unwrap();
    assert!(names(root)[..3].iter().all(|path| path.exists()));
}

/// Each entry of `root` whose name starts with the name of the state file, beside the file
/// itself: a side file, or one that a publication moved aside, which holds the rows that it found.
fn beside_the_file(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(FILE) && name != FILE)
        })
        .collect()
}

/// After a restore: no file moved aside, and a start of the part finds no row.
fn no_time_after(roots: &Roots, step: &str) {
    let root = &roots.state.path;
    assert!(
        beside_the_file(root)
            .iter()
            .all(|path| !path.to_string_lossy().contains(".damaged")),
        "{step}: {:?}",
        beside_the_file(root)
    );
    let start = started(root);
    assert!(
        matches!(start.found, TimesFound::Made | TimesFound::Read),
        "{step}: {:?}",
        start.found
    );
    assert!(start.zones.is_empty(), "{step}: {:?}", start.zones);
}

/// The rows of the part under `root`, read as a start reads them.
fn rows_of_home(root: &Path) -> usize {
    started(root)
        .zones
        .get("home")
        .map_or(0, |zone| zone.rows.len())
}

/// A node with the times of its records, and an archive of it taken with the state file in place.
fn archived() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    // Sealed with a passphrase that no restore here gives, so the accounts of the node stay, and
    // the new state file of the restore holds no time.
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    backup(
        &roots,
        Some(archive.clone()),
        true,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    // After the backup, whose read of the accounts folds the log into the file at its close.
    seeded(&roots.state.path);
    (dir, roots, archive)
}

/// A node with the times of its records, and an archive of it with no passphrase, whose accounts
/// a restore puts in a new state file in place of the one here.
fn archived_plain() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    seeded(&roots.state.path);
    (dir, roots, archive)
}

/// What the preview and the run with `--yes` say and do where the archive carries its accounts:
/// the check before the mark plans a new state file in place of the one here, whatever it holds,
/// the deletion lines of the run with `--yes` say so, and the run ends with no mark, the old file
/// aside unread, the accounts of the archive, and a start that finds no time. A dry run says that
/// line after its build.
fn replaced_by_the_restore(roots: &Roots, archive: &Path) {
    let root = &roots.state.path;
    let file = root.join(FILE);
    let planned = state::testing::restore_plan(
        &state::backup::PinnedRoot::open(root).unwrap(),
        true,
        state::state_file::RestoreWitness::Kept,
    )
    .unwrap();
    assert_eq!(
        planned.plan,
        StateFilePlan::Replaced {
            file: file.clone(),
            witness: state::state_file::RestoreWitness::Kept,
        }
    );
    let staged = state::backup::stage(archive, "0.1.0", None).unwrap();
    assert!(staged.accounts().is_some());
    let lines = deletion_lines(&staged, root, Some(&planned)).unwrap();
    assert_eq!(
        lines.last().unwrap(),
        &format!(
            "a new state file with the accounts of the archive, the serial witness of {} and no \
             time in it takes its place, and the old one goes aside",
            file.display()
        ),
        "{lines:#?}"
    );
    drop(staged);
    restore(roots, archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(
        beside_the_file(root)
            .iter()
            .any(|path| path.to_string_lossy().ends_with(REPLACED)),
        "{:?}",
        beside_the_file(root)
    );
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty());
}

/// An archive with its accounts in the clear puts them in a new state file over a state file that
/// reads, and the old file goes aside. The control: the sealed archive of
/// `a_restore_leaves_no_row` keeps the accounts of the file. Break: plan the accounts of the node
/// where the archive carries accounts.
#[test]
fn a_restore_with_the_accounts_of_its_archive_makes_a_new_state_file() {
    let (_dir, roots, archive) = archived_plain();
    replaced_by_the_restore(&roots, &archive);
}

/// A restore that keeps the accounts of the node, over a state file whose times do not read and
/// whose accounts do not copy, refuses before its mark with the part named and the advice to give
/// the passphrase, and every byte stays: the salvage after the mark would refuse at each run. The
/// control: the same file with the passphrase given restores. Break: skip the copy of the accounts
/// in the check before the mark.
// The break of a table exists only with debug assertions, so a release build of the tests leaves
// this out.
#[cfg(debug_assertions)]
#[test]
fn accounts_that_no_salvage_copies_refuse_a_restore_that_keeps_them_before_the_mark() {
    let (dir, roots, archive) = archived();
    let root = &roots.state.path;
    changed(root, "DROP TABLE times");
    state::testing::break_table(root, "tokens").unwrap();
    refused_before_the_mark(&roots, &archive, "the part auth does not read");
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("Give the passphrase of the archive"),
        "{refused}"
    );
    let passphrase = dir.path().join("passphrase");
    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
}

/// The state file of `root` closed, with free pages in it, the first trunk page of its free list
/// and the root page of the accounts overwritten: the times read, and no check of them reads
/// either page.
fn free_list_and_accounts_damaged(root: &Path) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    drop(started(root));
    let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
    raw.execute_batch(
        "CREATE TABLE spare (filler BLOB); \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40) \
         INSERT INTO spare SELECT zeroblob(3000) FROM n; \
         DROP TABLE spare; PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    let accounts: u64 = raw
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'accounts'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(raw);
    let header = std::fs::read(root.join(FILE)).unwrap();
    let trunk = u64::from(u32::from_be_bytes(header[32..36].try_into().unwrap()));
    assert!(trunk > 0, "no free list");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(root.join(FILE))
        .unwrap();
    for page in [trunk, accounts] {
        file.seek(SeekFrom::Start((page - 1) * 4096)).unwrap();
        file.write_all(&[0x5a; 4096]).unwrap();
    }
}

/// The state file of `root` closed, then cut inside a page at `at`, as a copy that was cut short
/// leaves it.
#[cfg(debug_assertions)]
fn cut(root: &Path, at: state::testing::Cut) {
    drop(started(root));
    state::testing::cut_inside(root, at).unwrap();
}

/// A state file cut inside the overflow chain of the accounts holds damaged accounts, not an error
/// of the disk: a restore that keeps them refuses before its mark with the part named and the
/// advice to give the passphrase, and every byte stays. With the passphrase, a new state file
/// takes its place, and the cut file goes aside. The check before the mark took every error of the
/// copy of these accounts as damage already, so what changes here are the words. Break: word the
/// code as SQLite does, and the refusal names an error of the disk.
#[cfg(debug_assertions)]
#[test]
fn a_state_file_cut_inside_the_accounts_is_damage_that_the_passphrase_replaces() {
    let (dir, roots, archive) = archived();
    let root = &roots.state.path;
    cut(root, state::testing::Cut::Accounts);
    refused_before_the_mark(&roots, &archive, "the part auth does not read");
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("the file ends before the pages that its header counts")
            && refused.contains("Give the passphrase of the archive")
            && !refused.contains("disk I/O error"),
        "{refused}"
    );
    let passphrase = dir.path().join("passphrase");
    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(
        beside_the_file(root)
            .iter()
            .any(|path| path.to_string_lossy().ends_with(REPLACED)),
        "{:?}",
        beside_the_file(root)
    );
    assert_eq!(started(root).found, TimesFound::Read);
}

/// A state file cut inside the serial witness, in a row of the witness or in the name of a row of
/// its quarantine, holds a witness that does not read: a restore, with the passphrase and without
/// it, takes the witness as lost, says so in its preview with the words of the cut, makes it again
/// with the mark of a lost history, and sets the cut file aside. Breaks: leave
/// `SQLITE_IOERR_SHORT_READ` out of the rule of damage, and the restore refuses for the disk at
/// each run; leave `name` out of the read of the quarantine, and the check finds no damage.
#[cfg(debug_assertions)]
#[test]
fn a_state_file_cut_inside_the_witness_is_a_witness_that_does_not_read() {
    let places = [
        state::testing::Cut::Witness,
        state::testing::Cut::Quarantine,
    ];
    for (at, given) in places.into_iter().flat_map(|at| [(at, false), (at, true)]) {
        let (dir, roots, archive) = archived();
        let root = &roots.state.path;
        cut(root, at);
        let passphrase = dir.path().join("passphrase");
        let passphrase = given.then_some(passphrase.as_path());
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, passphrase, false, "0.1.0", &mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(
            report.contains("the serial witness of this node is lost")
                && report.contains("the file ends before the pages that its header counts")
                && report.contains("the mark of a lost history")
                && !report.contains("disk I/O error"),
            "{at:?}, passphrase {given}: {report}"
        );
        restore(&roots, &archive, passphrase, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{at:?}, passphrase {given}: {error}"));
        assert!(
            !state::backup::unfinished(root),
            "{at:?}, passphrase {given}"
        );
        assert!(
            beside_the_file(root)
                .iter()
                .any(|path| path.to_string_lossy().contains(REPLACED)),
            "{at:?}, passphrase {given}: {:?}",
            beside_the_file(root)
        );
    }
}

/// A restore over a state file cut inside a command of the ledger that a start reads takes the
/// ledger of an archive that carries one, as it does over a damaged ledger, and sets the cut file
/// aside. Over an archive that carries no ledger, it keeps the ledger here, which does not read, so
/// it refuses and every octet stays. Break: leave `SQLITE_IOERR_SHORT_READ` out of the rule of the
/// copy, and the restore with a ledger in the archive refuses for the disk.
#[cfg(debug_assertions)]
#[test]
fn a_restore_over_a_cut_ledger_takes_the_ledger_of_the_archive_or_refuses() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    cut(root, state::testing::Cut::Ledger);
    restore(&roots, &archive, None, true, "0.1.0")
        .unwrap_or_else(|error| panic!("with a ledger: {error}"));
    assert!(!state::backup::unfinished(root));
    assert!(
        beside_the_file(root)
            .iter()
            .any(|path| path.to_string_lossy().contains(REPLACED)),
        "{:?}",
        beside_the_file(root)
    );

    let (dir, roots) = adopted();
    let root = &roots.state.path;
    let archive = dir.path().join("no-ledger.tar.gz");
    super::restore_era::archive_with_no_ledger(&roots, &archive);
    cut(root, state::testing::Cut::Ledger);
    let before = super::digests_under(root);
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("this archive carries no ledger") && !refused.contains("disk I/O error"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert_eq!(super::digests_under(root), before);
}

/// An attach of the accounts here that the disk fails, under a restore that keeps them, is no
/// damage either: the restore refuses with the error of the disk, asks for no passphrase, and
/// every octet stays. The control: a damaged first page of the file still asks for the passphrase
/// (`a_damaged_schema_under_kept_accounts_says_to_give_the_passphrase`). Break: take each error of
/// the attach as damaged accounts, and the refusal asks for the passphrase.
#[cfg(debug_assertions)]
#[test]
fn an_attach_of_the_accounts_that_the_disk_fails_asks_for_no_passphrase() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let before = as_it_was(root);
    state::testing::fail_the_next_attach_of_the_accounts(rusqlite::ffi::SQLITE_IOERR_READ);
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("disk I/O error")
            && !refused.contains("Give the passphrase")
            && !refused.contains("does not read"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert_eq!(as_it_was(root), before);
}

/// A state file cut inside the generation of the command of the running revision: a start reads
/// that command, so the open of the manager or its check of the running revision refuses with
/// the words of the cut and not those of the disk. Break: word the read of a command by revision
/// as SQLite does, and the refusal names the disk.
#[cfg(debug_assertions)]
#[test]
fn a_cut_in_the_command_of_the_running_revision_stops_a_start_with_its_words() {
    let (_dir, roots, _archive) = archived();
    cut(&roots.state.path, state::testing::Cut::RunningCommand);
    let refused = match ConfigManager::open(&roots) {
        Err(error) => error.to_string(),
        Ok(manager) => manager.verified_current().unwrap_err().to_string(),
    };
    assert!(
        refused.contains("the file ends before the pages that its header counts")
            && !refused.contains("disk I/O error"),
        "{refused}"
    );
}

/// A read of the accounts here that the disk fails, under a restore that keeps them, is no damage:
/// the restore refuses with the error of the disk, never asks for the passphrase of the archive,
/// which would replace healthy accounts, and every octet stays. Break: take each failure of the
/// copy of the accounts as damaged accounts, and the refusal asks for the passphrase.
#[cfg(debug_assertions)]
#[test]
fn a_read_of_the_accounts_that_the_disk_fails_asks_for_no_passphrase() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let before = as_it_was(root);
    state::testing::fail_the_next_read_of_rows("auth", rusqlite::ffi::SQLITE_IOERR_READ);
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("disk I/O error")
            && !refused.contains("Give the passphrase")
            && !refused.contains("does not read"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert_eq!(as_it_was(root), before);
}

/// A read of the serial witness of the node that the disk fails is no damage: a restore with the
/// passphrase refuses before its mark, and every byte stays, so no rule of a loss gives the node a
/// new witness in place of a healthy one. The control: the same restore with no failure goes in.
/// Break: count every error of a read as damage, and the restore takes the witness as lost and
/// replaces the file.
#[cfg(debug_assertions)]
#[test]
fn a_read_that_the_disk_fails_under_the_passphrase_replaces_nothing() {
    let (dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let before = as_it_was(root);
    let passphrase = dir.path().join("passphrase");
    state::testing::fail_the_next_read_of_rows("serials", rusqlite::ffi::SQLITE_IOERR_READ);
    let refused = restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("witness")
            && refused.contains("disk I/O error")
            && !refused.contains("does not read"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert_eq!(as_it_was(root), before);
    restore(&roots, &archive, Some(&passphrase), true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
}

/// A backup of a state file cut inside the overflow chain of the accounts refuses with the words
/// of a damaged part, and not with an error of the disk, which a retry would not mend. Break: leave
/// `SQLITE_IOERR_SHORT_READ` a failure of the copy.
#[cfg(debug_assertions)]
#[test]
fn a_backup_of_a_cut_state_file_says_that_the_accounts_do_not_read() {
    let (dir, roots, _archive) = archived();
    cut(&roots.state.path, state::testing::Cut::Accounts);
    let refused = backup(
        &roots,
        Some(dir.path().join("again.tar.gz")),
        true,
        None,
        "0.1.0",
    )
    .unwrap_err();
    assert!(
        refused.contains("the part auth does not read")
            && refused.contains("the file ends before the pages that its header counts")
            && !refused.contains("disk I/O error"),
        "{refused}"
    );
}

/// A backup of a state file cut inside a command of the ledger that is not finished refuses with
/// the words of the cut, at the read of the command. One cut inside the serial witness goes on, leaves the witness out of its
/// archive, and says why with the words of the cut, as for a damaged witness. Break: leave
/// `SQLITE_IOERR_SHORT_READ` out of the rule of the copy, and the backup of the witness refuses
/// for the disk; word the read of the ledger as SQLite does, and its refusal names the disk.
#[cfg(debug_assertions)]
#[test]
fn a_backup_of_a_cut_ledger_refuses_and_of_a_cut_witness_leaves_it_out() {
    let (dir, roots, _archive) = archived();
    cut(&roots.state.path, state::testing::Cut::Ledger);
    let refused = backup(
        &roots,
        Some(dir.path().join("again.tar.gz")),
        true,
        None,
        "0.1.0",
    )
    .unwrap_err();
    assert!(
        refused.contains("the file ends before the pages that its header counts")
            && !refused.contains("disk I/O error"),
        "{refused}"
    );

    let (dir, roots, _archive) = archived();
    cut(&roots.state.path, state::testing::Cut::Witness);
    let again = dir.path().join("again.tar.gz");
    let mut report = Vec::new();
    crate::cli::archive::backup_reporting(
        &roots,
        Some(again.clone()),
        true,
        None,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains("the archive carries no copy of the serial witness")
            && report.contains("the file ends before the pages that its header counts"),
        "{report}"
    );
    let manifest = state::backup::manifest_of(&again).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .all(|entry| !entry.path.ends_with(state::state_file::WITNESS_ENTRY_NAME)),
        "the archive carries no witness"
    );
}

/// A restore that keeps the accounts of the node, over times that read beside a damaged free list
/// and damaged accounts, refuses before its mark with the part named, in the preview and the run,
/// and every byte stays: the build of the restore copies the accounts whole, and these do not
/// copy. Break: copy the accounts only where the times do not read.
#[test]
fn accounts_that_do_not_copy_beside_times_that_read_refuse_before_the_mark() {
    let (_dir, roots, archive) = archived();
    free_list_and_accounts_damaged(&roots.state.path);
    refused_before_the_mark(&roots, &archive, "the part auth does not read");
}

/// A page that the parts share that does not read, under a restore that keeps the accounts of the
/// node, plans a salvage where the accounts still copy, which the run does. Break: refuse the
/// shared page where the accounts of the node stay.
#[test]
fn a_damaged_shared_page_is_salvaged_where_the_accounts_of_the_node_copy() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
    raw.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    raw.execute(
        "INSERT INTO schema_parts (part, version) VALUES (?1, 1)",
        ["x".repeat(17 << 20)],
    )
    .unwrap();
    drop(raw);
    salvaged_by_the_restore(
        &roots,
        &archive,
        "a page that the parts share does not read",
    );
}

/// A damaged schema on page 1, under a restore that keeps the accounts of the node, refuses before
/// the mark with the advice to give the passphrase: the accounts do not copy. Break: say to fix
/// the cause.
#[test]
fn a_damaged_schema_under_kept_accounts_says_to_give_the_passphrase() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let file = root.join(FILE);
    let mut bytes = std::fs::read(&file).unwrap();
    for byte in &mut bytes[100..4096] {
        *byte = 0x5a;
    }
    std::fs::write(&file, &bytes).unwrap();
    refused_before_the_mark(&roots, &archive, "Give the passphrase of the archive");
}

/// A backup copies neither the state file nor its side files, with the query log asked for too.
/// The control: the archive carries the ledger, `parts/control.sqlite`. Break: list `state.sqlite`
/// among the databases that a backup copies.
#[test]
fn a_backup_does_not_copy_the_times_of_records() {
    let (_dir, _roots, archive) = archived();
    let manifest = state::backup::manifest_of(&archive).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .any(|entry| entry.path == state::backup::ledger_entry())
    );
    let carried: Vec<&Path> = manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .filter(|path| path.to_string_lossy().starts_with(FILE))
        .collect();
    assert_eq!(carried, Vec::<&Path>::new());
}

/// A restore leaves no row: a new state file with no time takes the place of the file here, which
/// goes aside to `state.sqlite.replaced` with its rows, and a start finds no time. Break: publish
/// the file of the node as the build (the rows stay).
#[test]
fn a_restore_leaves_no_row() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    let before = std::fs::metadata(root.join(FILE)).unwrap().ino();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert_eq!(
        std::fs::metadata(root.join(REPLACED)).unwrap().ino(),
        before,
        "the file of the node goes aside"
    );
    no_time_after(&roots, "a run with no stop");
}

/// The words of the refusal where the restore keeps the part `query_log` of the node and that part
/// does not read.
const QUERY_LOG_UNREAD: &str = "the part query_log does not read";

/// The `-wal` of the state file under `root`: its bytes where it stands, or `None`.
fn wal_of(root: &Path) -> Option<Vec<u8>> {
    let [_, wal, _, _] = names(root);
    match std::fs::read(&wal) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("{}: {error}", wal.display()),
    }
}

/// A restore of `archive` refuses before its mark at its build, which keeps the part `query_log`
/// of the node, that does not read, with the advice `advice`: the preview gives the refusal of a
/// run with `--yes` and no line of a new state file in place of the one here, the run refuses
/// with the same words, no mark stands, nothing is swept, and every byte of the file and of its
/// side files stays, the `-wal` by its presence and its bytes too: only the `-shm` can take the
/// marks of a read.
fn refused_by_the_build(roots: &Roots, archive: &Path, advice: &str) {
    let root = &roots.state.path;
    let file = root.join(FILE);
    let later = later_files(root);
    let before = as_it_was(root);
    let wal = wal_of(root);

    let mut report = Vec::new();
    restore_reporting(roots, archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains(&format!(
            "with --yes, this restore is refused: the restore cannot replace the state file, \
             because {}: {QUERY_LOG_UNREAD}",
            file.display()
        )) && report.contains(advice),
        "{report}"
    );
    assert!(
        !report.contains("takes its place") && !report.contains("takes the place of"),
        "{report}"
    );
    assert_eq!(as_it_was(root), before, "the preview");
    assert_eq!(wal_of(root), wal, "the -wal after the preview");

    let refused = restore(roots, archive, None, true, "0.1.0").unwrap_err();
    run_refused(&refused, &file, QUERY_LOG_UNREAD);
    assert!(refused.contains(advice), "{refused}");
    assert!(!state::backup::unfinished(root));
    assert!(later.join("f00.toml").exists());
    assert_eq!(as_it_was(root), before, "the run with --yes");
    assert_eq!(wal_of(root), wal, "the -wal after the run with --yes");
    assert!(
        beside_the_file(root).is_empty(),
        "{:?}",
        beside_the_file(root)
    );
}

/// The advice of the refusal where no start salvages the node file.
const MOVE_IT_AWAY: &str =
    "Move the file and its side files away by hand, then run the same archive again";

/// The advice of [`MOVE_IT_AWAY`], followed: the state file and each side file that stands go
/// away by hand, and the same archive restores.
fn moved_away_and_restored(roots: &Roots, archive: &Path) {
    let root = &roots.state.path;
    let away = root.join("moved-away");
    std::fs::create_dir(&away).unwrap();
    for path in names(root) {
        if path.exists() {
            std::fs::rename(&path, away.join(path.file_name().unwrap())).unwrap();
        }
    }
    restore(roots, archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(root.join(FILE).exists());
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty());
}

/// A restore over a state file whose pages after the first two are damaged, from an archive that
/// carries no tree of the query log, refuses before its mark: the restore keeps the part
/// `query_log` of the node, which does not read, and never makes it empty. The accounts of the
/// archive take the place of those of the node, so the part of the query log is what refuses. No
/// start salvages the file, whose accounts do not copy either, so the refusal says to move it away
/// by hand, and the same archive then restores. A restore over a part of the times that does not
/// read, beside a part of the query log that reads, still makes the times empty
/// (`a_restore_over_a_part_with_a_table_gone_makes_it_again_empty`). Breaks: make the kept part
/// empty where it does not read (the run publishes a new file); advise a start, which refuses too.
#[test]
fn a_restore_over_damaged_pages_refuses_where_it_keeps_the_part_of_the_query_log() {
    let (_dir, roots, archive) = archived_plain();
    let root = &roots.state.path;
    drop(started(root));
    // The pages of the parts after the first two, overwritten, as a damaged disk leaves them.
    let file = root.join(FILE);
    let mut bytes = std::fs::read(&file).unwrap();
    assert!(bytes.len() > 4096 * 2);
    for byte in &mut bytes[4096 * 2..] {
        *byte = 0x5a;
    }
    std::fs::write(&file, &bytes).unwrap();
    refused_by_the_build(&roots, &archive, MOVE_IT_AWAY);
    moved_away_and_restored(&roots, &archive);
}

/// A preview changes nothing: the rows stand, and the deletion lines say that a run puts a new
/// state file with no time of records in place of the one here. The control of
/// `a_restore_leaves_no_row`.
#[test]
fn a_preview_keeps_the_times_of_records() {
    let (_dir, roots, archive) = archived();
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert_eq!(
        planned(&roots.state.path).unwrap().plan,
        StateFilePlan::Renewed {
            file: roots.state.path.join(FILE)
        }
    );
    assert_eq!(rows_of_home(&roots.state.path), 2);
}

/// A restore that a crash cut short after its mark, before or among its files, leaves the file of
/// the node with its rows in place, because its build goes in last, and the same archive again ends
/// with no time. Breaks: publish the build before the files (the rows are gone at the stop before
/// the publication), or publish nothing at a run that finds a mark (the rows stay).
#[test]
fn a_restore_that_a_crash_cut_short_empties_them_at_its_next_run() {
    for step in [
        "after the mark",
        "before the files",
        "before the publication",
    ] {
        let (_dir, roots, archive) = archived();
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(step));
        assert!(state::backup::unfinished(&roots.state.path), "{step}");
        assert_eq!(rows_of_home(&roots.state.path), 2, "{step}");
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        no_time_after(&roots, step);
    }
}

/// Twelve files of a revision past the archive's, which the sweep of a restore deletes.
fn later_files(root: &Path) -> PathBuf {
    let later = root.join("generations/99");
    std::fs::create_dir_all(&later).unwrap();
    for n in 0..12 {
        std::fs::write(later.join(format!("f{n:02}.toml")), "# later\n").unwrap();
    }
    later
}

/// The deletion lines of the run with `--yes` end with the line of the state file that the new file
/// of the restore replaces, after more swept files than the list shows, so the cut of the list
/// never hides it. A dry run says that line after its build. The state file is in no list of
/// deletions. Breaks: leave the line out, or list the file among the deletions.
#[test]
fn the_preview_names_the_state_file_whose_times_it_empties() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    later_files(root);
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let planned = planned(root).unwrap();
    let lines = deletion_lines(&staged, root, Some(&planned)).unwrap();
    assert_eq!(lines[0], "this deletes 12 files, including:", "{lines:#?}");
    assert_eq!(
        lines.last().map(String::as_str),
        Some(
            format!(
                "a new state file with the accounts of this node and no time of records takes \
                 the place of {}, and the old one goes aside",
                root.join(FILE).display()
            )
            .as_str()
        ),
        "{lines:#?}"
    );
    assert!(
        lines[..lines.len() - 1]
            .iter()
            .all(|line| !line.ends_with(FILE)),
        "{lines:#?}"
    );
}

/// A directory at `state.sqlite-journal` refuses a restore with `--yes` before its mark: nothing
/// is replaced or deleted, the part keeps its rows, and the mark is not written. The run refuses
/// it first at the check of the names of the state file, which holds the ledger. The preview names
/// it and the refusal of the times too. The control: with the directory gone, the same archive
/// restores. Break: check the names at the build alone, after the mark.
#[test]
fn a_directory_at_a_name_of_the_state_file_refuses_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    let journal = root.join(format!("{FILE}-journal"));
    std::fs::create_dir(&journal).unwrap();
    let later = later_files(root);

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains(
            "the state file cannot be replaced beside 1 entry that is no regular file, \
             including:"
        ) && report.contains(&format!("  {}", journal.display()))
            && report.contains("with --yes, the restore cannot replace the state file"),
        "{report}"
    );

    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.starts_with(&format!("{} is not a regular file", journal.display()))
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert!(later.join("f00.toml").exists());
    assert!(journal.is_dir());

    std::fs::remove_dir(&journal).unwrap();
    assert_eq!(rows_of_home(root), 2);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    no_time_after(&roots, "after the directory went");
    assert!(!later.exists());
}

/// The bytes of the state file and of each of its side files that stands under `root`.
fn bytes_of_the_file(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    names(root)
        .into_iter()
        .filter(|path| path.exists())
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}

/// Each name under a state root with its mode, and the bytes of each that starts with the name of
/// the state file.
type AsItWas = (Vec<(String, u32)>, Vec<(PathBuf, Vec<u8>)>);

/// Each name under `root` with its mode, and the bytes of each that starts with the name of the
/// state file, less its `-shm` and an empty `-wal`: what a preview or a refusal before the mark
/// leaves as it was.
fn as_it_was(root: &Path) -> AsItWas {
    use std::os::unix::fs::PermissionsExt as _;
    // A read of the ledger, which the state file holds, can leave its `-shm` and an empty `-wal`
    // beside a file in write-ahead logging, so the view leaves them out.
    let shm = format!("{FILE}-shm");
    let wal = format!("{FILE}-wal");
    let kept = |entry: &std::fs::DirEntry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        let empty = entry.metadata().is_ok_and(|metadata| metadata.len() == 0);
        name != shm && !(name == wal && empty)
    };
    let mut entries: Vec<(String, u32)> = std::fs::read_dir(root)
        .unwrap()
        .filter(|entry| kept(entry.as_ref().unwrap()))
        .map(|entry| {
            let entry = entry.unwrap();
            let mode = std::fs::symlink_metadata(entry.path())
                .unwrap()
                .permissions()
                .mode();
            (entry.file_name().to_string_lossy().into_owned(), mode)
        })
        .collect();
    entries.sort();
    let mut bytes: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(kept)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(FILE)
        })
        .map(|path| {
            let read = std::fs::read(&path).unwrap();
            (path, read)
        })
        .collect();
    bytes.sort();
    (entries, bytes)
}

/// A restore of `archive` refuses before its mark for what stands at `state.sqlite`: the preview
/// names the file and the refusal with `words`, the run with `--yes` refuses with them, no mark
/// stands, nothing is swept, and every byte of the file and of its side files stays.
fn refused_before_the_mark(roots: &Roots, archive: &Path, words: &str) {
    let root = &roots.state.path;
    let file = root.join(FILE);
    let later = later_files(root);
    let before = as_it_was(root);

    let mut report = Vec::new();
    restore_reporting(roots, archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains(&format!(
            "the state file cannot be replaced at {}",
            file.display()
        )) && report.contains("with --yes, the restore cannot replace the state file, because")
            && report.contains(words),
        "{report}"
    );
    assert_eq!(as_it_was(root), before, "the preview");

    let refused = restore(roots, archive, None, true, "0.1.0").unwrap_err();
    run_refused(&refused, &file, words);
    assert!(!state::backup::unfinished(root));
    assert!(later.join("f00.toml").exists());
    assert_eq!(as_it_was(root), before, "the run with --yes");
}

/// The refusal of a run with `--yes` of [`refused_before_the_mark`]: the refusal of the check of
/// the state file, with `words` and the name of `file`. A second name of the file refuses first at
/// the check of the names of the state file, which holds the ledger, with its own words.
fn run_refused(refused: &str, file: &Path, words: &str) {
    if words == SECOND_NAME {
        assert!(
            refused.starts_with(&format!("{} has 2 names", file.display()))
                && refused.contains("Nothing was replaced"),
            "{refused}"
        );
        return;
    }
    assert!(
        refused.starts_with("the restore cannot replace the state file, because")
            && refused.contains(&file.display().to_string())
            && refused.contains(words),
        "{refused}"
    );
}

/// The words of the refusal where the state file has a second name.
const SECOND_NAME: &str = "it has 2 names";

/// The state file of `root` gone, with its side files, and a database of another program in its
/// place, application id 7, with the `-wal` and the `-shm` that it had open.
fn another_programs_database(root: &Path) {
    let [file, wal, shm, _] = names(root);
    for path in names(root) {
        let _ = std::fs::remove_file(path);
    }
    let other = rusqlite::Connection::open(&file).unwrap();
    other
        .execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA application_id = 7; \
             CREATE TABLE notes (note TEXT); INSERT INTO notes VALUES ('kept');",
        )
        .unwrap();
    let (log, shared) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    drop(other);
    std::fs::write(&wal, &log).unwrap();
    std::fs::write(&shm, &shared).unwrap();
}

/// A database of another program at `state.sqlite`, with its side files, refuses a restore before
/// its mark with the words of a file that is not the state file, and the preview names it. Its
/// bytes stay. The control: with it moved away, the same archive restores. Break: leave the look
/// at the file to the build (the preview names no refusal).
#[test]
fn a_database_of_another_program_at_the_state_file_refuses_a_restore_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    another_programs_database(root);
    refused_before_the_mark(
        &roots,
        &archive,
        "is not the state file of this server: its application id is 0x7",
    );
    for path in names(root) {
        let _ = std::fs::remove_file(path);
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
}

/// Bytes that are no database at `state.sqlite`, with a `-wal` of bytes too, refuse a restore
/// before its mark, and the preview names the file. Break: as the test above.
#[test]
fn bytes_that_are_no_database_at_the_state_file_refuse_a_restore_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    let [file, wal, _, _] = names(root);
    for path in names(root) {
        let _ = std::fs::remove_file(path);
    }
    std::fs::write(&file, vec![0x5a; 8192]).unwrap();
    std::fs::write(&wal, vec![0xa5; 100]).unwrap();
    refused_before_the_mark(
        &roots,
        &archive,
        "is not the state file of this server: it is not a SQLite database",
    );
}

/// A state file that a later build wrote, with the part `signing_keys` that this build keeps in a
/// file of its own and the part of the times at version 9, refuses a restore before its mark: the
/// salvage would put the part of the later build aside. Break: check the parts after the mark
/// alone (the run stops under its mark), or count the part past the build as damage before the
/// part that this build does not keep (the restore salvages the file).
#[test]
fn a_state_file_of_a_later_build_refuses_a_restore_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
    raw.execute_batch(
        "INSERT INTO schema_parts (part, version) VALUES ('signing_keys', 30); \
         UPDATE schema_parts SET version = 9 WHERE part = 'record_times';",
    )
    .unwrap();
    drop(raw);
    refused_before_the_mark(
        &roots,
        &archive,
        "it holds the part signing_keys, which this build does not know",
    );
    assert!(
        beside_the_file(root).is_empty(),
        "{:?}",
        beside_the_file(root)
    );
}

/// A part of the times at its version with a table gone, `times` or `points`, does not stop a
/// restore under its mark: the check of a start finds the damage, and the restore makes the part
/// again empty in a new file. The run ends with no mark, and a start finds no time. Break: copy
/// the part with no check of its structure (the build fails its check, and every run refuses).
#[test]
fn a_restore_over_a_part_with_a_table_gone_makes_it_again_empty() {
    for table in ["times", "points"] {
        let (_dir, roots, archive) = archived();
        let root = &roots.state.path;
        drop(started(root));
        let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
        raw.execute_batch(&format!("DROP TABLE {table}")).unwrap();
        drop(raw);
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{table}: {error}"));
        assert!(!state::backup::unfinished(root), "{table}");
        assert!(
            beside_the_file(root)
                .iter()
                .any(|path| path.to_string_lossy().ends_with(REPLACED)),
            "{table}: {:?}",
            beside_the_file(root)
        );
        let start = started(root);
        assert_eq!(start.found, TimesFound::Read, "{table}");
        assert!(start.zones.is_empty(), "{table}: {:?}", start.zones);
    }
}

/// A salvage of a start, here of a part whose table `times` is gone, that a stop cut short after it
/// moved the damaged file aside leaves its marker and no state file. A restore finishes that
/// publication before its build, puts its own new file in place, and ends: the marker is gone, and
/// a start finds no time. Break: leave the publication to the next start (the marker stands after
/// the restore).
// The stop of a publication is a hook of a build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_restore_finishes_a_salvage_that_a_stop_cut_short() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let file = root.join(FILE);
    let raw = rusqlite::Connection::open(&file).unwrap();
    raw.execute_batch("DROP TABLE times").unwrap();
    drop(raw);
    state::publish::stop_after_the_move_of_the_file();
    let stopped = state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
    assert!(
        stopped
            .to_string()
            .contains("the test stops the publication here"),
        "{stopped}"
    );
    assert!(root.join(state::publish::MARKER).exists());
    assert!(!file.exists());

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!root.join(state::publish::MARKER).exists());
    assert!(!state::backup::unfinished(root));
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty(), "{:?}", start.zones);
}

/// A restore that finds no state file makes one for the accounts of the archive, with no time in
/// it, and ends: the next start reads it. Break: make no file at the restore (the start makes
/// it, with no account).
#[test]
fn a_restore_with_no_state_file_makes_one_with_no_time() {
    let (_dir, roots, archive) = archived_plain();
    let root = &roots.state.path;
    for path in names(root) {
        let _ = std::fs::remove_file(path);
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(!bytes_of_the_file(root).is_empty());
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty());
}

/// A preview over a state file with a commit in its `-wal` that no checkpoint took leaves every
/// name of the state root with its mode, and the bytes of the file and of its side files. Its check
/// of the times reads a copy. Break: run the checks on the file of the node (the close of the check
/// folds the log into the file and deletes the side files).
#[test]
fn a_preview_leaves_the_state_file_and_its_side_files_as_they_were() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    let [_, wal, shm, _] = names(root);
    assert!(std::fs::metadata(&wal).unwrap().len() > 0 && shm.exists());
    let before = as_it_was(root);
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    assert_eq!(as_it_was(root), before);
    assert_eq!(rows_of_home(root), 2);
}

/// The state file of `root` closed, with its log folded in, and `sql` run on it with no check.
fn changed(root: &Path, sql: &str) {
    drop(started(root));
    let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
    raw.execute_batch(sql).unwrap();
    drop(raw);
}

/// What the preview and the run with `--yes` say and do where the part, or a page that the parts
/// share, does not read: the check before the mark says that a new state file takes the place of
/// the old one, with `words` in its reason, the deletion lines of the run with `--yes` say so, and
/// the run ends with no mark, the old file aside and a start that finds no time. A dry run says
/// that line after its build.
fn salvaged_by_the_restore(roots: &Roots, archive: &Path, words: &str) {
    let root = &roots.state.path;
    let file = root.join(FILE);
    let planned = planned(root).unwrap();
    let StateFilePlan::Salvage {
        file: named,
        problem,
        ..
    } = &planned.plan
    else {
        panic!("{planned:?}");
    };
    assert_eq!(named, &file);
    assert!(problem.contains(words), "{problem}");
    // The words name the file of the node, never the copy that the check read.
    assert!(
        !problem.contains(FILE) || problem.contains(&file.display().to_string()),
        "{problem}"
    );
    let staged = state::backup::stage(archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, root, Some(&planned)).unwrap();
    assert_eq!(
        lines.last().unwrap(),
        &format!(
            "the times of records in {} do not read ({problem}), so a new state file with no time \
             in it takes its place, and the old one goes aside",
            file.display()
        ),
        "{lines:#?}"
    );
    drop(staged);
    restore(roots, archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(
        beside_the_file(root)
            .iter()
            .any(|path| path.to_string_lossy().ends_with(REPLACED)),
        "{:?}",
        beside_the_file(root)
    );
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty());
}

/// A version of the part that no build writes, past the range of a version, is damage of the part:
/// the restore makes it again and ends, as its preview says. Break: read the version only as the
/// open of a part reads it (the read fails after the mark, and every run stops under it).
#[test]
fn a_version_that_no_build_writes_is_made_again_by_a_restore() {
    let (_dir, roots, archive) = archived();
    changed(
        &roots.state.path,
        "UPDATE schema_parts SET version = 4294967296 WHERE part = 'record_times'",
    );
    salvaged_by_the_restore(
        &roots,
        &archive,
        "at schema version 4294967296, which no build writes",
    );
}

/// A damaged schema on page 1, a page that the parts share, refuses a start, and a restore from an
/// archive that carries no tree of the query log refuses before its mark, in the preview and in
/// the run: no part of the node file reads, and the restore keeps the part `query_log` of the
/// node. The refusal says to move the file away by hand, and the same archive then restores. A
/// damaged value in the shared rows over a file that opens is still made again
/// (`a_value_past_the_bound_in_the_parts_is_made_again_by_a_restore`). Breaks: make the kept part
/// empty where it does not read (the run publishes a new file); advise a start, which refuses too.
#[test]
fn a_damaged_shared_page_refuses_a_restore_that_keeps_the_part_of_the_query_log() {
    let (_dir, roots, archive) = archived_plain();
    let root = &roots.state.path;
    drop(started(root));
    let file = root.join(FILE);
    let mut bytes = std::fs::read(&file).unwrap();
    for byte in &mut bytes[100..4096] {
        *byte = 0x5a;
    }
    std::fs::write(&file, &bytes).unwrap();
    refused_by_the_build(&roots, &archive, MOVE_IT_AWAY);
    moved_away_and_restored(&roots, &archive);
}

/// A row of `schema_parts` whose value is past the bound of a value is damage of a page that the
/// parts share: a start refuses with those words, the check before the mark and the build agree
/// that a new file takes its place, and the restore ends. Break: take a value past the bound as no
/// damage (the check before the mark refuses, the build does too).
#[test]
fn a_value_past_the_bound_in_the_parts_is_made_again_by_a_restore() {
    let (_dir, roots, archive) = archived_plain();
    let root = &roots.state.path;
    drop(started(root));
    let raw = rusqlite::Connection::open(root.join(FILE)).unwrap();
    // The CHECK of the column holds a name to 32 bytes, so the value comes in past it, as a damaged
    // cell holds it.
    raw.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    raw.execute(
        "INSERT INTO schema_parts (part, version) VALUES (?1, 1)",
        ["x".repeat(17 << 20)],
    )
    .unwrap();
    drop(raw);
    let refused = state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("a page that the parts share does not read"),
        "{refused}"
    );
    replaced_by_the_restore(&roots, &archive);
}

/// A marker of a salvage whose new file is gone, with no state file, refuses a restore with
/// `--yes` before its mark, and the preview names the marker and changes nothing: the finish of
/// that publication refuses. Break: a preview that takes the marker for none.
// The stop of a publication is a hook of a build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_publication_that_cannot_finish_refuses_a_restore_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    changed(root, "DROP TABLE times");
    state::publish::stop_after_the_move_of_the_file();
    state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
    std::fs::remove_file(root.join(state::publish::NEW_FILE)).unwrap();
    assert!(root.join(state::publish::MARKER).exists() && !root.join(FILE).exists());

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    let marker = root.join(state::publish::MARKER).display().to_string();
    assert!(
        report.contains(&format!(
            "{marker}: the publication of the state file of a salvage"
        )) && report.contains("nothing was replaced"),
        "{report}"
    );
    assert!(!state::backup::unfinished(root));
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains(&marker), "{refused}");
    assert!(!state::backup::unfinished(root));
    assert!(root.join(state::publish::MARKER).exists());
}

/// A marker of the publication of a restore of another archive refuses this restore with `--yes`
/// before its mark, with words that name both archives and say to finish the other first. Break:
/// finish a marker of a restore whatever its archive.
// The stop of a publication is a hook of a build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_marker_of_a_restore_refuses_a_restore_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    std::fs::copy(root.join(FILE), root.join(state::publish::RESTORE_FILE)).unwrap();
    let held = state::auth_lock::AuthLock::take_waiting(root, || {}).unwrap();
    state::publish::stop_after_the_move_of_the_file();
    let kind = state::publish::Kind::Restore(state::publish::Restored {
        fingerprint: String::from("0123abcd"),
        selection: Vec::new(),
    });
    state::publish::publish(root, kind, &held).unwrap_err();
    drop(held);
    assert!(root.join(state::publish::MARKER).exists());

    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("a restore of the archive 0123abcd is between its steps")
            && refused.contains("Run the restore of 0123abcd again with --yes to finish it"),
        "{refused}"
    );
    assert!(root.join(state::publish::RESTORE_FILE).exists());
    assert!(!state::backup::unfinished(root));
    assert!(root.join(state::publish::MARKER).exists());
}

/// A state file that the user of the restore cannot write, here mode 0400, refuses a restore with
/// `--yes` before its mark, with words that name its mode and its owner, and the preview names it.
/// The rows stand. A user that is root writes any file, so the test does not run as root. Break:
/// copy the file with no look at its owner and its mode (the publication fails under the mark).
#[test]
fn a_state_file_that_this_user_cannot_write_refuses_a_restore_before_the_mark() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let file = root.join(FILE);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
    refused_before_the_mark(
        &roots,
        &archive,
        "this user cannot write it: its mode is 0400, and its owner is the user",
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(rows_of_home(root), 2);
}

/// The state file of `root`, here with its table `times` gone, salvaged by a start that a stop cut
/// short right after it placed its marker: the marker and the new file stand beside the old file.
#[cfg(debug_assertions)]
fn salvage_stopped_after_its_marker(root: &Path) {
    changed(root, "DROP TABLE times");
    state::publish::stop_after_the_marker();
    state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
    assert!(
        root.join(state::publish::MARKER).exists()
            && root.join(state::publish::NEW_FILE).exists()
            && root.join(FILE).exists()
    );
}

/// The new file of a publication that waits, which holds the part `signing_keys` of a later build,
/// refuses a restore before its mark: the run first finishes that publication, as a start does, so
/// the words name the state file, which that new file now is, and say that the finish came first.
/// Breaks: build with no finish (the build of the old file, which reads, goes on); say nothing of
/// the finish in the refusal.
#[cfg(debug_assertions)]
#[test]
fn the_refusal_names_the_new_file_of_a_publication_that_waits() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    salvage_stopped_after_its_marker(root);
    let new = root.join(state::publish::NEW_FILE);
    let raw = rusqlite::Connection::open(&new).unwrap();
    raw.execute_batch("INSERT INTO schema_parts (part, version) VALUES ('signing_keys', 30)")
        .unwrap();
    drop(raw);
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains(&format!(
            "{}: it holds the part signing_keys",
            root.join(FILE).display()
        )),
        "{refused}"
    );
    assert!(
        refused.contains(
            "(the publication of a new state file that a stop cut short was finished first)"
        ),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert!(!new.exists() && !root.join(state::publish::MARKER).exists());
}

/// Where a salvage waits with its new file and the old file still stands, the preview names the
/// publication that waits by its marker, and stops there. The lines of the plan of the deletes,
/// which no preview reaches beside a marker now, still say that the run first moves the old file
/// aside and puts the new one in its place, then a build takes its place, and the run does so and
/// ends. Breaks: leave the finish out of the lines; let the preview go past the marker.
#[cfg(debug_assertions)]
#[test]
fn a_salvage_that_waits_is_named_by_the_preview_and_finished_by_the_run() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    salvage_stopped_after_its_marker(root);
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    let marker = root.join(state::publish::MARKER).display().to_string();
    assert!(
        report.ends_with(&format!(
            "{marker}: the publication of the state file of a salvage is between its steps. \
             Start the server to finish it, or run the restore with --yes, which finishes it \
             first\nnothing was replaced\n"
        )),
        "{report}"
    );
    let [file, wal, shm, journal] = names(root);
    let moved: Vec<String> = [wal, shm, journal, file.clone()]
        .iter()
        .filter(|path| path.exists())
        .map(|path| path.display().to_string())
        .collect();
    let planned = planned(root).unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, root, Some(&planned)).unwrap();
    drop(staged);
    let finish = format!(
        "it first finishes the publication of {} that a stop cut short: it moves {} aside to {}, \
         and puts the new file in its place",
        root.join(state::publish::NEW_FILE).display(),
        moved.join(", "),
        root.join("state.sqlite.damaged").display()
    );
    assert_eq!(
        lines[lines.len() - 2..],
        [
            finish,
            format!(
                "a new state file with the accounts of this node and no time of records takes \
                 the place of {}, and the old one goes aside",
                file.display()
            )
        ],
        "{lines:#?}"
    );

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(root));
    assert!(!root.join(state::publish::MARKER).exists());
    assert!(root.join("state.sqlite.damaged").exists());
    let start = started(root);
    assert_eq!(start.found, TimesFound::Read);
    assert!(start.zones.is_empty());
}

/// A state file with a second name outside the state root, a hard link, refuses a restore with
/// `--yes` before its mark: the restore would change the mode of the file under that name too as it
/// moves it aside. The run refuses it first at the check of the names of the state file, which
/// holds the ledger. The preview names it, and the file under the other name keeps its bytes.
/// Break: take a file with two names (the move aside narrows the mode under both).
#[test]
fn a_state_file_with_a_second_name_refuses_a_restore_before_the_mark() {
    let (dir, roots, archive) = archived();
    let root = &roots.state.path;
    drop(started(root));
    let other = dir.path().join("kept.sqlite");
    std::fs::hard_link(root.join(FILE), &other).unwrap();
    let kept = std::fs::read(&other).unwrap();
    refused_before_the_mark(&roots, &archive, SECOND_NAME);
    assert_eq!(std::fs::read(&other).unwrap(), kept);
    std::fs::remove_file(&other).unwrap();
    assert_eq!(rows_of_home(root), 2);
}

/// A state root swapped for a link to a second root right after the claim of a restore: the
/// preview and the run with `--yes` change nothing of the second root. Its state file keeps its
/// rows, every name and mode, and the bytes of each name of the state file, and the folder of a
/// copy that stands in it stays. The run with `--yes` refuses. Break: drop the look at the path in
/// the check before the mark (the preview deletes the folder of the second root).
#[test]
fn a_state_root_swapped_after_the_claim_leaves_the_other_root_as_it_was() {
    for yes in [false, true] {
        let (dir, roots, archive) = archived();
        let other = dir.path().join("other");
        std::fs::create_dir(&other).unwrap();
        seeded(&other);
        std::fs::create_dir(other.join(format!("{}x", state::state_file::SCRATCH_PREFIX))).unwrap();
        let before = as_it_was(&other);
        let run: Box<dyn FnMut()> = {
            let (root, other) = (roots.state.path.clone(), other.clone());
            let moved = dir.path().join("moved");
            Box::new(move || {
                std::fs::rename(&root, &moved).unwrap();
                std::os::unix::fs::symlink(&other, &root).unwrap();
            })
        };
        super::super::restore::RESTORE_RUNS_AT
            .with(|at| *at.borrow_mut() = Some(("after the claim", run)));
        let mut report = Vec::new();
        let ran = restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut report);
        super::super::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
        if yes {
            assert!(ran.is_err(), "{ran:?}");
        }
        assert_eq!(as_it_was(&other), before, "yes: {yes}");
        assert_eq!(rows_of_home(&other), 2, "yes: {yes}");
    }
}
