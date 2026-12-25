//! A state file that ends inside a page, as a copy that was cut short leaves it, at a start and at
//! the check of a restore. The cut is damage of the part that holds it, as a damaged page of that
//! part is, and every other error of the disk refuses and changes nothing.

use super::*;
use crate::publish::FILE;
use crate::short_read::CUT;
use crate::state_file::testing::{self, Cut};
use crate::witness::WitnessFound;

/// A state root with a state file that a start made, then closed.
fn made() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    testing::state_file(root.path()).unwrap();
    root
}

/// The bytes of each name under `root` that starts with the name of the state file.
fn files(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(FILE))
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    found.sort();
    found
}

/// The root page of `table` in the state file of `root` filled with bytes that no page holds.
fn page_damaged(root: &Path, table: &str) {
    let path = root.join(FILE);
    let page: usize = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[(page - 1) * 4096..page * 4096].fill(0x5a);
    std::fs::write(&path, bytes).unwrap();
}

/// The first word of the debug form of `value`: its kind.
fn kind(value: &impl std::fmt::Debug) -> String {
    format!("{value:?}")
        .split([' ', '{', '('])
        .next()
        .unwrap()
        .to_owned()
}

/// The names under `root` that a start leaves beside the state file, its side files aside, and
/// whether the state file kept the octets of `before`.
fn left(root: &Path, before: &[u8]) -> (Vec<String>, bool) {
    let found = files(root);
    let names = found
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| name != FILE && !name.ends_with("-wal") && !name.ends_with("-shm"))
        .collect();
    let kept = found
        .iter()
        .any(|(name, bytes)| name == FILE && bytes == before);
    (names, kept)
}

/// The kind of the answer of a start, then of the opens of the accounts and of the ledger that
/// follow it, and whether the start set no name aside and left the state file in place, at its
/// length. A start that goes on writes into the file, so its octets change.
fn started(root: &Path) -> (String, bool) {
    let before = std::fs::read(root.join(FILE)).unwrap();
    let answer = match open_at_start(root, &mut |_| {}) {
        Ok(mut opened) => {
            let accounts = opened.auth().map(drop).map_err(|error| kind(&error));
            let ledger = opened.control().map(drop).map_err(|error| kind(&error));
            format!("started, accounts {accounts:?}, ledger {ledger:?}")
        }
        Err(StateFileError::PartDamaged { part, .. }) => format!("part {part} damaged"),
        Err(error) => kind(&error),
    };
    let (names, _) = left(root, &before);
    let length = std::fs::metadata(root.join(FILE)).unwrap().len();
    (
        answer,
        names.is_empty() && length == u64::try_from(before.len()).unwrap(),
    )
}

/// A start over a file cut inside the witness, the part `query_log` or the times makes that part
/// again, as it does over a damaged page: a new state file from the parts that read, and the old
/// file aside with every octet. What the start says of the part names the cut. Break: leave
/// `SQLITE_IOERR_SHORT_READ` out of the rule of damage, and the start refuses with an error of
/// the disk.
#[test]
fn a_start_over_a_part_cut_inside_a_page_makes_that_part_again_and_keeps_the_file() {
    let cuts = [
        Cut::Witness,
        Cut::Quarantine,
        Cut::Frames,
        Cut::Evidence,
        Cut::QueryLog,
        Cut::Times,
    ];
    for cut in cuts {
        let root = made();
        testing::cut_inside(root.path(), cut).unwrap();
        let before = std::fs::read(root.path().join(FILE)).unwrap();
        let mut opened = open_at_start(root.path(), &mut |_| {})
            .unwrap_or_else(|error| panic!("{cut:?}: {error}"));
        let said = match cut {
            Cut::Witness | Cut::Quarantine | Cut::Frames | Cut::Evidence => {
                let control = opened.control().unwrap();
                match opened.witness(&control).unwrap().found {
                    WitnessFound::Damaged { problem, .. } => problem,
                    found => panic!("{cut:?}: {found:?}"),
                }
            }
            Cut::QueryLog => match opened.query_log_found() {
                QueryLogFound::Damaged { problem, .. } => problem.clone(),
                found => panic!("{cut:?}: {found:?}"),
            },
            _ => match opened.record_times().unwrap().found {
                crate::record_times::TimesFound::Damaged { problem, .. } => problem,
                found => panic!("{cut:?}: {found:?}"),
            },
        };
        assert!(said.contains(CUT), "{cut:?}: {said}");
        drop(opened);
        let aside = files(root.path());
        assert!(
            aside
                .iter()
                .any(|(name, bytes)| name != FILE && *bytes == before),
            "{cut:?}: the cut file stays aside: {:?}",
            aside.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
    }
}

/// The accounts and the ledger, which a start never makes again: a start over a file cut inside
/// either sets no file aside and makes no part again, so neither comes back empty, as over a
/// damaged page of them. A restore that keeps the accounts of the node plans the same over a cut
/// and over a damaged page, and so does one that takes the accounts of the archive. The rule of
/// the cut changes none of these answers. Break: let a start make the accounts again, and they
/// read.
#[test]
fn a_cut_of_the_accounts_or_the_ledger_never_comes_back_empty() {
    let cases = [
        (Cut::Accounts, "accounts", "display"),
        (Cut::Ledger, "commands", "summary"),
    ];
    for (cut, table, column) in cases {
        let damaged = made();
        page_damaged(damaged.path(), table);
        let cut_short = made();
        testing::cut_inside(cut_short.path(), cut).unwrap();
        let (page, page_kept) = started(damaged.path());
        let (cut_answer, cut_kept) = started(cut_short.path());
        match cut {
            // The start checks no row of the accounts, so it goes on either way, and so do the
            // opens: the accounts fail at their first read of a row.
            Cut::Accounts => assert_eq!(cut_answer, page, "{cut:?}: the start"),
            // The check of a start finds the damaged page of the ledger and refuses. It cannot find
            // the cut, since SQLite fills the short page with zeros for `integrity_check`: the
            // open of the ledger reads the unfinished command and refuses. The test that follows
            // holds the words, and a cut in a finished command.
            _ => assert!(
                page == "part control damaged" && cut_answer.contains("ledger Err"),
                "{cut:?}: {page} / {cut_answer}"
            ),
        }
        eprintln!("{cut:?}: the start: {page}");
        assert!(page_kept && cut_kept, "{cut:?}: {page}");
        // The start made no empty part in place of them: a read of the table itself, and not of an
        // index of it, still fails, either way.
        for root in [damaged.path(), cut_short.path()] {
            let read = Connection::open(root.join(FILE)).unwrap().query_row(
                &format!("SELECT sum(length({column})) FROM {table}"),
                [],
                |row| row.get::<_, Option<i64>>(0),
            );
            assert!(read.is_err(), "{cut:?}: {read:?}");
        }
        for accounts in [false, true] {
            let plan = |root: &Path| match testing::restore_plan(
                &crate::backup::PinnedRoot::open(root).unwrap(),
                accounts,
                RestoreWitness::Kept,
            ) {
                Ok(planned) => kind(&planned.plan),
                Err(StateFileError::PartDamaged { part, .. }) => format!("part {part} damaged"),
                Err(error) => kind(&error),
            };
            let (cut_plan, page_plan) = (plan(cut_short.path()), plan(damaged.path()));
            eprintln!("{cut:?}: the restore, accounts of the archive {accounts}: {page_plan}");
            assert_eq!(
                cut_plan, page_plan,
                "{cut:?}: the restore, accounts of the archive {accounts}"
            );
        }
    }
}

/// A start over a file cut inside a command of the ledger: the check of the start passes, since
/// `integrity_check` fills the short page with zeros. Where the command is unfinished, the open of
/// the ledger reads it and refuses with the words of the cut, and a restore is the way back. Where
/// the command finished and is not the command of the running revision, the open of the ledger
/// does not read it. A start also reads the command of the running revision, which the tests of
/// the binary hold. Either way no file goes aside and no part comes back empty. Break: word the cut
/// in the read of the ledger as SQLite does, and the refusal names the disk.
#[test]
fn a_start_over_a_cut_ledger_refuses_where_it_reads_the_command() {
    let root = made();
    testing::cut_inside(root.path(), Cut::Ledger).unwrap();
    let before = std::fs::read(root.path().join(FILE)).unwrap();
    let mut opened = open_at_start(root.path(), &mut |_| {}).unwrap();
    let refused = opened.control().err().unwrap();
    assert!(
        refused.to_string().contains(CUT) && !refused.to_string().contains("disk I/O error"),
        "{refused}"
    );
    drop(opened);
    assert_eq!(left(root.path(), &before).0, Vec::<String>::new());

    let root = made();
    testing::cut_inside(root.path(), Cut::FinishedLedger).unwrap();
    let before = std::fs::read(root.path().join(FILE)).unwrap();
    let mut opened = open_at_start(root.path(), &mut |_| {}).unwrap();
    drop(opened.control().unwrap());
    drop(opened);
    assert_eq!(left(root.path(), &before).0, Vec::<String>::new());
}

/// A file cut inside `schema_parts`, a page that the parts share: a start refuses, as over a
/// damaged shared page, with the words of damage and of the cut, and changes no octet. Break:
/// leave `SQLITE_IOERR_SHORT_READ` out of the rule of damage, and the start refuses with an error
/// of the disk.
#[test]
fn a_start_over_a_cut_shared_page_refuses_with_the_words_of_damage() {
    let root = made();
    testing::cut_inside(root.path(), Cut::Shared).unwrap();
    let before = files(root.path());
    let refused = open_at_start(root.path(), &mut |_| {}).err().unwrap();
    assert!(
        matches!(&refused, StateFileError::Store(StoreError::NotADatabase { problem, .. })
            if problem.contains("a page that the parts share does not read") && problem.contains(CUT)),
        "{refused:?}"
    );
    assert_eq!(files(root.path()), before);
}

/// A read of the witness that the disk fails, with another code of SQLite, is no damage: a start
/// refuses with it and changes no octet, and so does the check of a restore that takes the accounts
/// of the archive. The control: the same start with no failure starts. Break: take every error of
/// the disk as damage, and the start makes the witness again with the mark of a lost history.
#[test]
fn a_read_that_the_disk_fails_refuses_a_start_and_a_restore_and_changes_nothing() {
    let root = made();
    let before = files(root.path());
    crate::short_read::hooks::fail_the_next_read_of_rows(
        "serials",
        rusqlite::ffi::SQLITE_IOERR_READ,
    );
    let refused = open_at_start(root.path(), &mut |_| {}).err().unwrap();
    assert!(refused.to_string().contains("disk I/O error"), "{refused}");
    assert_eq!(files(root.path()), before, "the start");
    crate::short_read::hooks::fail_the_next_read_of_rows(
        "serials",
        rusqlite::ffi::SQLITE_IOERR_READ,
    );
    let refused = testing::restore_plan(
        &crate::backup::PinnedRoot::open(root.path()).unwrap(),
        true,
        RestoreWitness::Kept,
    )
    .err()
    .unwrap();
    assert!(refused.to_string().contains("disk I/O error"), "{refused}");
    assert_eq!(files(root.path()), before, "the check of the restore");
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
}
