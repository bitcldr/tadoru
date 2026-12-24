//! The tests of `tadoru restore` with the serial witness, after the call: the dry run changes
//! nothing of the data directory, it says what the run then does, a union of rows past the limit
//! refuses before the mark, and a stop at each step of a restore, then the same archive again, ends
//! where a run with no stop ends.

use std::collections::BTreeMap;

use dns_proto::Serial;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};
use crate::cli::zone_command::ZoneWitnessCommand;

/// The mode, the inode, the time of the last change in nanoseconds and the octets of an entry, or
/// no octets for a directory.
type Entry = (u32, u64, i128, Option<Vec<u8>>);

/// What a step opened of the databases of the state root, which [`tree`] reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// Nothing: every octet and every time stays.
    Nothing,
    /// Each database, as a start opens it. An open of the ledger file of an older build or `state.sqlite` by
    /// this build moves the file change counter of the header of SQLite and the number beside it
    /// that says for which change the header holds (octets 24 to 27 and 92 to 95), and the time
    /// of the file, with no row written. Those eight octets and the time are left out; every
    /// other octet is read, so a row that a step wrote still shows.
    Stores,
}

/// Each entry under `top`, the roots included, by its path below `top`: what a step that changes
/// nothing leaves as it was, with what `opened` allows of a database.
fn tree(top: &Path, opened: Opened) -> BTreeMap<PathBuf, Entry> {
    use std::os::unix::fs::MetadataExt as _;
    let mut found = BTreeMap::new();
    let mut walk = vec![top.to_path_buf()];
    while let Some(at) = walk.pop() {
        let Ok(names) = std::fs::read_dir(&at) else {
            continue;
        };
        for name in names {
            let path = name.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let octets = match meta.is_dir() {
                true => {
                    walk.push(path.clone());
                    None
                }
                false => Some(std::fs::read(&path).unwrap()),
            };
            let mut changed =
                i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            let database = path
                .extension()
                .is_some_and(|extension| extension == "sqlite");
            let mut octets = octets;
            if opened == Opened::Stores
                && database
                && let Some(octets) = octets.as_mut().filter(|octets| octets.len() >= 100)
            {
                octets[24..28].fill(0);
                octets[92..96].fill(0);
                changed = 0;
            }
            found.insert(
                path.strip_prefix(top).unwrap().to_path_buf(),
                (meta.mode(), meta.ino(), changed, octets),
            );
        }
    }
    found
}

/// Whether `path` is one of the roots, or one of the locks that `manual/server/backup.md` says a
/// restore takes: the lock of the state root, `auth.gate` and `auth.lock`, and with `--yes`
/// `prune.lock`. Only those can be made or change in a restore that replaces nothing.
fn allowed(path: &Path) -> bool {
    let name = path.to_string_lossy();
    matches!(name.as_ref(), "config" | "state" | "run")
        || name.starts_with(&format!("state/{}", state::owner::FILE))
        || name == format!("state/{}", state::auth_lock::FILE)
        || name == "state/auth.gate"
        || name == format!("state/{}", state::prune_lock::FILE)
}

/// The entries of `after` that differ from `before`, made, changed or gone, and that are not
/// [`allowed`].
fn changed(before: &BTreeMap<PathBuf, Entry>, after: &BTreeMap<PathBuf, Entry>) -> Vec<PathBuf> {
    let mut paths: Vec<&PathBuf> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter(|path| before.get(*path) != after.get(*path) && !allowed(path))
        .cloned()
        .collect()
}

/// The top of the data directory of `roots`.
fn top(roots: &Roots) -> PathBuf {
    roots.state.path.parent().unwrap().to_path_buf()
}

/// `zone witness` `words`, run as the command line runs it, which must land.
fn witness_command(roots: &Roots, command: ZoneWitnessCommand) {
    witness::run(roots, command).unwrap();
}

/// A node that served `home.arpa` at serial 1 through one start, with an archive taken while the
/// witness also held a row of `other.test` at 40. After the backup, a reset forgets that row, and
/// a raise puts the row of `home.arpa` at 5. So the merge brings the row of `other.test` back, and
/// the revision of the restore moves `home.arpa` from 1 to 6.
fn moved_after_the_backup() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted_with_zone(ZONE);
    super::witness_commands::a_start(&roots);
    witness_command(
        &roots,
        ZoneWitnessCommand::Raise {
            apex: String::from("other.test"),
            serial: 40,
            max_expire: Some(3600),
            old_serials: None,
        },
    );
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    witness_command(
        &roots,
        ZoneWitnessCommand::Reset {
            apex: String::from("other.test"),
        },
    );
    witness_command(
        &roots,
        ZoneWitnessCommand::Raise {
            apex: String::from("home.arpa"),
            serial: 5,
            max_expire: None,
            old_serials: None,
        },
    );
    (dir, roots, archive)
}

/// A command of the witness that stopped after step 1, as a crash leaves it: its audit row at
/// `received` in the ledger, and nothing in the witness. A preflight settles it `failed`, which
/// writes both stores.
fn a_command_after_step_one(roots: &Roots) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let mut row = store
        .read_all()
        .unwrap()
        .rows
        .into_iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .unwrap();
    row.serial = Serial::new(9);
    let now = state::backup::now();
    let intent = store
        .intent_of(
            state::WitnessCommandKind::Raise,
            &[state::WitnessWrite::Raise {
                row,
                head: state::FreezeHead::NotFrozen,
                stated_expire: None,
                stated_old: None,
            }],
            UnixSeconds::new(now.value()),
        )
        .unwrap();
    let control = state::ControlStore::open(&roots.state.path).unwrap();
    control
        .record_witness_command(
            state::new_command_id(),
            &intent,
            "uid:0",
            &store.file().unwrap(),
            UnixSeconds::new(now.value()),
        )
        .unwrap();
}

/// A restore with its report written to a buffer, and the report as lines.
fn report_of(roots: &Roots, archive: &Path, yes: bool) -> Result<Vec<String>, String> {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, yes, "0.1.0", &mut report)?;
    Ok(String::from_utf8(report)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect())
}

/// A row of the witness by its apex, first serial, last serial, state and whether it holds a
/// digest.
type Row = (Vec<u8>, u32, u32, state::WitnessState, bool);

/// The rows of the witness of `roots` as `list` reads them, with the mark of a lost history.
fn rows_of(roots: &Roots) -> (bool, Vec<Row>) {
    match config::witness_list(roots).unwrap() {
        config::WitnessListing::Read { file, rows, .. } => (
            file.history_lost.is_some(),
            rows.rows
                .into_iter()
                .map(|row| {
                    (
                        row.apex,
                        row.first.value(),
                        row.serial.value(),
                        row.state,
                        row.digest.is_some(),
                    )
                })
                .collect(),
        ),
        other => panic!("no store reads: {other:?}"),
    }
}

/// The serial of the SOA of `home.arpa` in the config root of `roots`, which the revision of a
/// restore writes there.
fn text_serial(roots: &Roots) -> u32 {
    let text =
        std::fs::read_to_string(roots.config.path.join("zones/home-arpa/records.zone")).unwrap();
    let after = text.split_once("SOA").unwrap().1;
    let after = after.split_once('(').map_or(after, |(_, rest)| rest);
    after
        .split_whitespace()
        .find_map(|word| word.parse().ok())
        .unwrap()
}

/// The lines of a merge that name a row, and the count of the rows that change nothing, of a
/// report: what the dry run says that the merge does, and what the merge says that it did.
fn row_lines(report: &[String]) -> Vec<&String> {
    report
        .iter()
        .filter(|line| {
            line.starts_with("home.arpa.:")
                || line.starts_with("other.test.:")
                || line.contains("of the rows of the copy change nothing here")
        })
        .collect()
}

/// The dry run changes nothing under the data directory but its roots and its locks: no octet,
/// inode or time of a database, of the witness, of their logs, of a generation or of the config
/// root, although the witness here holds a command that the run settles. The control: on an empty
/// data directory, the same dry run makes the roots and the locks alone, which the test allows.
/// Break: run the preflight on the stores of the state root in place of their copies.
#[test]
fn the_dry_run_changes_nothing_but_the_roots_and_the_locks() {
    let (_dir, roots, archive) = moved_after_the_backup();
    a_command_after_step_one(&roots);
    let before = tree(&top(&roots), Opened::Nothing);
    let said = report_of(&roots, &archive, false).unwrap();
    assert_eq!(
        changed(&before, &tree(&top(&roots), Opened::Nothing)),
        Vec::<PathBuf>::new()
    );
    assert!(
        said.iter().any(|line| line.contains("would settle")),
        "the dry run names the settle of the command: {said:#?}"
    );

    let new = tempfile::tempdir().unwrap();
    let fresh = super::restore_witness::empty_roots(new.path());
    report_of(&fresh, &archive, false).unwrap();
    let made = tree(new.path(), Opened::Nothing);
    assert!(!made.is_empty(), "the dry run makes the roots");
    assert!(
        made.keys().all(|path| allowed(path)),
        "{:?}",
        made.keys().collect::<Vec<_>>()
    );
}

/// The rows and the restored serials of the dry run are those of the run: the lines of the rows
/// that the merge changes, the count of those it leaves, and the serial that the dry run says that
/// `home.arpa` moves to, which the text of the revision and its row then hold after a start. The
/// control: the row of `other.test` that the dry run brings back is in the witness after the run.
/// Break: preview the merge against a store with no row of `home.arpa`.
#[test]
fn the_dry_run_gives_the_rows_and_the_serials_of_the_run() {
    let (_dir, roots, archive) = moved_after_the_backup();
    let previewed = report_of(&roots, &archive, false).unwrap();
    let moves = previewed
        .iter()
        .find(|line| line.starts_with("zone home-arpa (home.arpa.): its serial moves from 1 to"))
        .unwrap_or_else(|| panic!("{previewed:#?}"));
    let to: u32 = moves
        .split(" to ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|serial| serial.parse().ok())
        .unwrap_or_else(|| panic!("{moves}"));
    assert_eq!(to, 6, "{moves}");

    let ran = report_of(&roots, &archive, true).unwrap();
    assert!(!row_lines(&previewed).is_empty(), "{previewed:#?}");
    assert_eq!(row_lines(&ran), row_lines(&previewed), "{ran:#?}");
    assert_eq!(text_serial(&roots), to);
    super::witness_commands::a_start(&roots);
    let (lost, rows) = rows_of(&roots);
    assert!(!lost);
    let serial_of = |apex: &[u8]| {
        rows.iter()
            .find(|row| row.0 == apex)
            .map(|row| (row.1, row.2, row.3))
    };
    assert_eq!(
        serial_of(b"\x04home\x04arpa\x00"),
        Some((1, to, state::WitnessState::Served))
    );
    assert_eq!(
        serial_of(b"\x05other\x04test\x00"),
        Some((40, 40, state::WitnessState::Served))
    );
}

/// A row of `count` served apexes `<prefix>N.test` at serial 40, written into the witness of
/// `roots`.
fn rows_into(roots: &Roots, prefix: &str, count: usize) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let writes: Vec<state::WitnessWrite> = (0..count)
        .map(|n| {
            let name = format!("{prefix}{n}");
            let mut apex = vec![u8::try_from(name.len()).unwrap()];
            apex.extend_from_slice(name.as_bytes());
            apex.extend_from_slice(b"\x04test\x00");
            state::WitnessWrite::Serve(state::WitnessRow {
                apex,
                first: Serial::new(40),
                serial: Serial::new(40),
                digest: Some([7; 32]),
                digest_version: 1,
                state: state::WitnessState::Served,
                zone_id: None,
                served_at: UnixSeconds::new(100),
                max_expire: Some(604_800),
                spent_at: None,
            })
        })
        .collect();
    for batch in writes.chunks(10_000) {
        store.record(batch).unwrap();
    }
}

/// The variable that runs [`a_union_past_the_limit_refuses_before_the_mark_and_keeps_the_octets`]
/// in its child process.
const UNION_CHILD: &str = "TADORU_TEST_RESTORE_UNION_CHILD";

/// The copy of an archive of another node with 60,000 apexes, and a witness here of 60,000 others,
/// each with the row of `home.arpa`: the union is past the limit of 100,000 rows. The dry run says
/// that `--yes` refuses and changes nothing. The run refuses before its mark with the count and
/// the reset, and leaves every octet of the data directory but its locks and the counters of the
/// headers of the databases that it opened ([`Opened::Stores`]). The control: 50,000 and 49,999,
/// with the row of the zone, at the limit, restore. Break: refuse in the merge, after the mark, as
/// a preflight that previews nothing would.
///
/// Each merge of 100,000 rows is one long write, which holds the write queue of the process for
/// seconds, and every other test of this binary waits 5 seconds at most in that queue. So the test
/// runs in a child process of its own.
#[test]
fn a_union_past_the_limit_refuses_before_the_mark_and_keeps_the_octets() {
    if std::env::var_os(UNION_CHILD).is_none() {
        crate::tests::child::in_a_child(
            "cli::tests::restore_runs::a_union_past_the_limit_refuses_before_the_mark_and_keeps_the_octets",
            UNION_CHILD,
        );
        return;
    }
    for (there, here, refused) in [(60_000, 60_000, true), (50_000, 49_999, false)] {
        let (other, other_roots) = adopted_with_zone(ZONE);
        super::witness_commands::a_start(&other_roots);
        rows_into(&other_roots, "there", there);
        let archive = other.path().join("other.tar.gz");
        backup(&other_roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let (_dir, roots) = adopted_with_zone(ZONE);
        super::witness_commands::a_start(&roots);
        rows_into(&roots, "here", here);
        let (before, opened) = (
            tree(&top(&roots), Opened::Nothing),
            tree(&top(&roots), Opened::Stores),
        );
        let previewed = report_of(&roots, &archive, false).unwrap();
        assert_eq!(
            changed(&before, &tree(&top(&roots), Opened::Nothing)),
            Vec::<PathBuf>::new(),
            "the dry run"
        );
        let run = report_of(&roots, &archive, true);
        match refused {
            true => {
                assert!(
                    previewed.iter().any(|line| line.starts_with("with --yes, ")
                        && line.contains("20001 over its limit of 100000")),
                    "{previewed:#?}"
                );
                // A preview that said a refusal of --yes does not ask for that run.
                assert!(
                    !previewed
                        .iter()
                        .any(|line| line.contains("Run it again with --yes")),
                    "{previewed:#?}"
                );
                let error = run.unwrap_err();
                assert!(error.contains("20001 over its limit of 100000"), "{error}");
                assert!(
                    error.contains("tadoru zone witness reset <apex>"),
                    "{error}"
                );
                assert!(!state::backup::unfinished(&roots.state.path));
                let after = tree(&top(&roots), Opened::Stores);
                assert_eq!(changed(&opened, &after), Vec::<PathBuf>::new());
            }
            false => {
                assert!(
                    !previewed.iter().any(|line| line.contains("over its limit")),
                    "{previewed:#?}"
                );
                run.unwrap();
                assert_eq!(rows_of(&roots).1.len(), 100_000);
            }
        }
    }
}

/// The steps of a restore with `--yes`, in their order.
const STEPS: [&str; 12] = [
    "after the claim",
    "before the build is placed",
    "after the preflight",
    "after the mark",
    "after the accounts",
    "before the files",
    "before the publication",
    "after the publication",
    "after the manager",
    "after the witness",
    "after the adoption",
    "after the reconcile",
];

/// A stop at each step of a restore, as a crash there, then the same archive again, ends with the
/// rows and the serial of a run with no stop. A stop after the revision of the restore can end one
/// serial further, since the second revision judges against the row that the first one raised, and
/// never behind. The control: the run with no stop. Break: a rerun that merges nothing where the
/// mark of the restore stands.
#[test]
fn a_stop_at_each_step_then_the_same_archive_ends_as_a_run_with_no_stop() {
    let ended = |roots: &Roots| {
        super::witness_commands::a_start(roots);
        (text_serial(roots), rows_of(roots))
    };
    let (_dir, roots, archive) = moved_after_the_backup();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let (serial, rows) = ended(&roots);
    assert_eq!(serial, 6);

    for step in STEPS {
        let (_dir, roots, archive) = moved_after_the_backup();
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        let stopped = stopped.unwrap_err();
        assert!(stopped.contains(step), "{stopped}");
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        let (again, again_rows) = ended(&roots);
        match step {
            "after the adoption" | "after the reconcile" => {
                assert!(again == serial || again == serial + 1, "{step}: {again}");
                let mut expected = rows.clone();
                for row in &mut expected.1 {
                    if row.0 == b"\x04home\x04arpa\x00" {
                        row.2 = again;
                    }
                }
                assert_eq!(again_rows, expected, "{step}");
            }
            _ => {
                assert_eq!(again, serial, "{step}");
                assert_eq!(again_rows, rows, "{step}");
            }
        }
    }
}

/// The paths of the files that a restore of `archive` puts in place one by one, in their order:
/// each entry of its manifest but the copy of the serial witness and the parts of the state file,
/// which go in another way.
#[cfg(debug_assertions)]
fn placed_files(archive: &Path) -> Vec<PathBuf> {
    let staged = state::backup::stage(archive, "0.1.0", None).unwrap();
    staged
        .manifest
        .entries
        .iter()
        .filter(|entry| {
            !entry.encrypted
                && !entry.path.starts_with("witness-copy")
                && !entry.path.starts_with("parts")
        })
        .map(|entry| entry.path.clone())
        .collect()
}

/// The octets of each of `paths` under the state root of `roots`, or none where it is not there.
#[cfg(debug_assertions)]
fn octets_of(roots: &Roots, paths: &[PathBuf]) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    paths
        .iter()
        .map(|path| {
            (
                path.clone(),
                std::fs::read(roots.state.path.join(path)).ok(),
            )
        })
        .collect()
}

/// A stop after each file that a restore puts in place, as a crash between two files there, then
/// the same archive again, ends with the files, the rows and the serial of a run with no stop. A
/// new generation made after the backup stands at the node, so a stop between two files leaves
/// the files of two configurations mixed. The control: the run with no stop. Break: a run where
/// the mark of a restore stands keeps each file that already stands at its name.
#[cfg(debug_assertions)]
#[test]
fn a_stop_after_each_placed_file_then_the_same_archive_ends_as_a_run_with_no_stop() {
    use state::backup::stops::{Side, stop_at};
    let changed_after = || {
        let (dir, roots, archive) = moved_after_the_backup();
        super::applied(&roots, "enabled = false\n");
        (dir, roots, archive)
    };
    let ended = |roots: &Roots| {
        super::witness_commands::a_start(roots);
        (text_serial(roots), rows_of(roots))
    };
    let (_dir, roots, archive) = changed_after();
    let placed = placed_files(&archive);
    assert!(placed.len() > 1, "{placed:?}");
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    let files = octets_of(&roots, &placed);
    assert!(
        files.iter().all(|(_, octets)| octets.is_some()),
        "{files:?}"
    );
    let (serial, rows) = ended(&roots);
    assert_eq!(serial, 6);

    for path in &placed {
        let (_dir, roots, archive) = changed_after();
        stop_at(Some((path.clone(), Side::After)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        stop_at(None);
        let stopped = stopped.unwrap_err();
        assert!(
            stopped.contains("a test stopped the restore after"),
            "{}: {stopped}",
            path.display()
        );
        assert!(
            state::backup::unfinished(&roots.state.path),
            "{}",
            path.display()
        );
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "{}",
            path.display()
        );
        assert_eq!(octets_of(&roots, &placed), files, "{}", path.display());
        assert_eq!(ended(&roots), (serial, rows.clone()), "{}", path.display());
    }
}
