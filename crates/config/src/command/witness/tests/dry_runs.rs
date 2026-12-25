//! The dry run of the witness of a restore, its lines, and whether the restore holds the witness.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use state::SerialWitness;

use super::commands::raised_by_hand;
use super::commands::stopped;
use super::restores::{
    built, copy_of, ledger, lost_at, parts_restored, served_node, served_row, staged_ledger,
};
use super::*;
use crate::command::witness::{
    WitnessPreflight, WitnessRestore, WitnessRestoreError, WitnessRestoreRefused,
    restore_holds_witness,
};

/// Each file under `root`, with its octets and its inode, by its path below `root`.
fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>, u64)> {
    fn walk(root: &Path, at: &Path, into: &mut Vec<(PathBuf, Vec<u8>, u64)>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            let found = std::fs::symlink_metadata(&path).unwrap();
            if found.is_dir() {
                walk(root, &path, into);
            } else {
                let octets = std::fs::read(&path).unwrap_or_default();
                into.push((
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    octets,
                    found.ino(),
                ));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort();
    files
}

/// What stands of the witness of a node before its restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Here {
    /// A store that served, with an audit row at `received` that a settle writes.
    Settles,
    /// A store that served, with an audit row at `received` whose rows landed: its entry is open.
    Landed,
    /// The mark, and no part `serials` in the state file.
    Missing,
    /// A store whose last write waits in its `-wal`.
    Pending,
    /// The mark, and a part that does not read: its row of the lineage is gone.
    Damaged,
    /// Neither the mark nor a store.
    Absent,
}

/// A node with `here` of its witness.
fn node(here: Here) -> tempfile::TempDir {
    if here == Here::Absent {
        let (dir, manager, _live) = serving();
        drop(manager);
        return dir;
    }
    let dir = served_node();
    let file = state_root(&dir).join(state::STATE_FILE);
    match here {
        Here::Settles | Here::Landed => {
            let control = ControlStore::open(&state_root(&dir)).unwrap();
            raised_by_hand(&dir, &control, [4; 16], 7, NOW, here == Here::Landed);
        }
        Here::Missing => state::testing::witness_dropped(&state_root(&dir)).unwrap(),
        Here::Pending => {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let mut held = row(&store.read_all().unwrap(), "example.test")
                .unwrap()
                .clone();
            held.serial = Serial::new(9);
            store.write_row_as_is(&held).unwrap();
            let names = ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"];
            let crashed: Vec<Vec<u8>> = names
                .iter()
                .map(|name| std::fs::read(state_root(&dir).join(name)).unwrap())
                .collect();
            drop(store);
            for (name, octets) in names.iter().zip(crashed) {
                std::fs::write(state_root(&dir).join(name), octets).unwrap();
            }
        }
        Here::Damaged => rusqlite::Connection::open(&file)
            .unwrap()
            .execute_batch("DELETE FROM store")
            .unwrap(),
        Here::Absent => {}
    }
    dir
}

const EVERY: [Here; 6] = [
    Here::Settles,
    Here::Landed,
    Here::Missing,
    Here::Pending,
    Here::Damaged,
    Here::Absent,
];

/// The dry run of the witness as `tadoru restore` runs it, at `NOW + 10`: the copies of the
/// ledgers first, the read of the witness of the node from a copy of its state file, which
/// decides as the run decides, then the preflight on the copies.
pub(super) fn dry_run_at(
    root: &Path,
    staged: &Path,
    copy: Option<&SerialWitness>,
    scratch: &Path,
) -> Result<WitnessPreflight, WitnessRestoreRefused> {
    let copies = WitnessRestore::dry_copies(root, staged, scratch)?;
    let mark = copies.node().mark;
    let (here_marked, staged_marked) = copies.marks(mark)?;
    let pinned = state::backup::PinnedRoot::open(root).unwrap();
    let staging = tempfile::tempdir().unwrap();
    let witnessed = copy.is_some() || staged_marked;
    let decide = |here: &state::WitnessHere| {
        crate::command::witness::decided_here(here, witnessed, UnixSeconds::new(NOW + 10))
    };
    let (_, here) =
        state::state_file::restore_preview(&pinned, false, staging.path(), here_marked, &decide)
            .map_err(|error| WitnessRestoreRefused {
                settled: Vec::new(),
                error: WitnessRestoreError::Store(match error {
                    state::state_file::StateFileError::Store(error) => error,
                    other => state::StoreError::Failed {
                        operation: "reading the state file for the dry run",
                        problem: other.to_string(),
                    },
                }),
                dry_run: true,
                copied: false,
            })?;
    let unknown = mark == state::NodeMark::Unknown;
    WitnessRestore::dry_run(
        copies,
        (here, unknown),
        copy,
        crate::command::witness::tests::RESTORE,
        UnixSeconds::new(NOW + 10),
        scratch,
    )
}

/// The dry run over `dir` with the copy of another node that served, and a staged ledger of its
/// own.
fn dry(
    dir: &tempfile::TempDir,
    staged: &Path,
    copy: &SerialWitness,
) -> Result<WitnessPreflight, WitnessRestoreRefused> {
    let scratch = tempfile::tempdir().unwrap();
    dry_run_at(&state_root(dir), staged, Some(copy), scratch.path())
}

/// The dry run changes no octet, no name and no inode of the state root, the state file and each
/// of its names included, nor of the staged ledger, for each kind of witness here: one whose audit
/// row its settle writes, one whose last write waits in its log, a damaged part, a part that is
/// gone, and none. It still settles on its copies. Break: run the preflight on the stores in place,
/// and the settle and the mark change them.
#[test]
fn the_dry_run_changes_no_file_of_the_node_or_of_the_staged_ledger() {
    let (_other, copy) = copy_of(&served_node());
    for here in EVERY {
        let dir = node(here);
        let (staged_dir, staged) = ledger();
        drop(staged);
        let (root, held) = (snapshot(&state_root(&dir)), snapshot(staged_dir.path()));
        let preflight = dry(&dir, staged_dir.path(), &copy).unwrap();
        assert_eq!(snapshot(&state_root(&dir)), root, "{here:?}");
        assert_eq!(snapshot(staged_dir.path()), held, "{here:?}");
        assert!(preflight.dry_run);
        assert_eq!(
            !preflight.settled.is_empty(),
            matches!(here, Here::Settles | Here::Landed),
            "{here:?}"
        );
    }
}

/// The dry run gives what the preflight of the run then gives over the same files: what stands,
/// the settles, the preview of the merge and every row after the restore, for each kind of
/// witness here, the rows of a log that waits included. Break: copy the file of a store without
/// its `-wal`, and the row that waits there is missing from the dry run.
#[test]
fn the_dry_run_gives_the_rows_of_the_run() {
    let (_other, copy) = copy_of(&served_node());
    for here in EVERY {
        let dir = node(here);
        let (staged_dir, staged) = ledger();
        let dry = dry(&dir, staged_dir.path(), &copy).unwrap();
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let run = WitnessRestore {
            signing: crate::command::witness::tests::RESTORE,
            state_root: &state_root(&dir),
            ledger: &control,
            copy: Some(&copy),
            now: UnixSeconds::new(NOW + 10),
        }
        .preflight(&staged, false, scratch.path())
        .unwrap();
        assert_eq!(
            (dry.here, dry.witnessed, dry.lost),
            (run.here, run.witnessed, run.lost),
            "{here:?}"
        );
        assert_eq!(dry.settled, run.settled, "{here:?}");
        assert_eq!(dry.merge, run.merge, "{here:?}");
        assert_eq!(dry.rows, run.rows, "{here:?}");
        assert_eq!(dry.past_bound, run.past_bound, "{here:?}");
        if here == Here::Pending {
            let apex = wire("example.test");
            assert_eq!(dry.rows[&apex].content.serial, 9);
        }
    }
}

/// The dry run holds the state file to a regular file before it copies anything, as the run does:
/// a link at `state.sqlite` refuses it, with the name, and the file that the link names keeps its
/// octets. The control: the regular file of the tests above.
#[test]
fn the_dry_run_refuses_a_link_at_a_name_of_the_witness() {
    let (_other, copy) = copy_of(&served_node());
    let dir = served_node();
    let file = state_root(&dir).join(state::STATE_FILE);
    let outside = dir.path().join("outside.sqlite");
    std::fs::rename(&file, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &file).unwrap();
    let before = std::fs::read(&outside).unwrap();
    let (staged_dir, _staged) = ledger();
    let refused = dry(&dir, staged_dir.path(), &copy).unwrap_err();
    assert!(
        refused.to_string().contains(&file.display().to_string()),
        "{refused}"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), before);
}

/// The lines of a dry run say what it would settle, and those of the preflight of the run what it
/// settled. A lost witness here names its remake, and the preview names each new row of the copy,
/// fenced. A copy whose row equals the row here changes nothing, which the count says. Break: give
/// a dry run the words of a settle that happened.
#[test]
fn the_lines_of_a_preflight_say_what_it_would_do() {
    let (_other, copy) = copy_of(&served_node());
    let dir = node(Here::Settles);
    let (staged_dir, staged) = ledger();
    let lines = dry(&dir, staged_dir.path(), &copy).unwrap().lines();
    assert!(
        lines[0].starts_with("the restore would settle command 04040404"),
        "{lines:?}"
    );
    assert!(
        lines.contains(&String::from(
            "1 of the rows of the copy change nothing here"
        )),
        "{lines:?}"
    );
    let control = ControlStore::open(&state_root(&dir)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let run = WitnessRestore {
        signing: crate::command::witness::tests::RESTORE,
        state_root: &state_root(&dir),
        ledger: &control,
        copy: Some(&copy),
        now: UnixSeconds::new(NOW + 10),
    }
    .preflight(&staged, false, scratch.path())
    .unwrap()
    .lines();
    assert!(
        run[0].starts_with("the restore settled command 04040404"),
        "{run:?}"
    );

    let dir = node(Here::Damaged);
    let (staged_dir, _staged) = ledger();
    let lines = dry(&dir, staged_dir.path(), &copy).unwrap().lines();
    assert!(
        lines[0].starts_with("the serial witness of this node is lost: ")
            && lines[0].contains(". The restore makes it again with the mark of a lost history"),
        "{lines:?}"
    );
    assert!(
        lines.contains(&String::from(
            "example.test.: a new row from the copy, first 1, serial 1, fenced"
        )),
        "{lines:?}"
    );
}

/// The restore holds the witness for its revision only where a part stands after the merge: a node
/// with no witness and an archive with no copy makes none, and holds none. The controls: the same
/// node with a copy, which the restore gives a part with a lost history, and a node with its own
/// part. Break: hold the witness after every merge.
#[test]
fn the_restore_holds_the_witness_only_where_a_store_stands() {
    use state::state_file::RestoreWitness;
    let (_other, copy) = copy_of(&served_node());
    for (here, with_copy, holds) in [
        (Here::Absent, false, false),
        (Here::Absent, true, true),
        (Here::Settles, false, true),
    ] {
        let dir = node(here);
        parts_restored(
            &dir,
            match (here, with_copy) {
                (Here::Absent, false) => RestoreWitness::Unmade,
                (Here::Absent, true) => RestoreWitness::Unowned {
                    at: UnixSeconds::new(NOW + 10),
                },
                _ => RestoreWitness::Kept,
            },
        );
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let restored = WitnessRestore {
            signing: crate::command::witness::tests::RESTORE,
            state_root: &state_root(&dir),
            ledger: &control,
            copy: with_copy.then_some(&copy),
            now: UnixSeconds::new(NOW + 10),
        }
        .merge()
        .unwrap();
        assert_eq!(
            restore_holds_witness(&restored, &state_root(&dir)),
            holds,
            "{here:?} {with_copy}"
        );
        let stands = !matches!(
            SerialWitness::look(&state_root(&dir)).unwrap(),
            state::WitnessLook::Absent
        );
        assert_eq!(stands, holds, "{here:?} {with_copy}");
        let lines = restored.lines();
        match (here, with_copy) {
            (Here::Absent, false) => assert_eq!(
                lines,
                [
                    "this node has no serial witness, and the archive carries no copy, so the \
                  restore made none: the next start is a first start"
                ]
            ),
            (Here::Absent, true) => {
                assert!(
                    lines[0].starts_with("this node had no serial witness of its own"),
                    "{lines:?}"
                );
                assert!(
                    lines.contains(&String::from(
                        "example.test.: a new row from the copy, first 1, serial 1, fenced"
                    )),
                    "{lines:?}"
                );
            }
            _ => {}
        }
    }
}

/// The preview names each row that the merge changes by its rule, with the serial of the copy
/// that a `raise` or a `reset` must pass for a W past the bound, and the mark of a spent history,
/// and counts the rows that change nothing. A copy with a lost history names the mark that it
/// brings. Break: leave out a row past the bound because its row here stays as it was.
#[test]
fn the_preview_names_each_rule_of_the_merge() {
    use state::{MergeKind, MergedRow, WitnessContent, WitnessFile, WitnessMerge};
    let content = |first: u32, serial: u32, state: WitnessState| WitnessContent {
        first: Serial::new(first),
        serial: Serial::new(serial),
        digest: None,
        digest_version: 1,
        state,
    };
    let merged = |name: &str, kind, local, archive, merged, spent| MergedRow {
        apex: wire(name),
        kind,
        local,
        archive,
        merged,
        spent,
    };
    let served = WitnessState::Served;
    let fenced = WitnessState::Fenced;
    let merge = WitnessMerge {
        signing: state::RestoredSigning::default(),
        rows: vec![
            merged(
                "a.test",
                MergeKind::New,
                None,
                content(5, 5, served),
                content(5, 5, fenced),
                None,
            ),
            merged(
                "b.test",
                MergeKind::OneFirst,
                Some(content(1, 3, served)),
                content(1, 9, served),
                content(1, 9, served),
                Some(UnixSeconds::new(NOW)),
            ),
            merged(
                "c.test",
                MergeKind::TwoFirsts,
                Some(content(1, 3, served)),
                content(7, 9, served),
                content(1, 9, fenced),
                None,
            ),
            merged(
                "d.test",
                MergeKind::TwoFirstsPastBound,
                Some(content(0, 3, fenced)),
                content(2_147_483_648, 2_147_483_650, served),
                content(0, 3, fenced),
                None,
            ),
            merged(
                "e.test",
                MergeKind::OneFirst,
                Some(content(1, 3, served)),
                content(1, 2, served),
                content(1, 3, served),
                None,
            ),
        ],
        copy: WitnessFile {
            made_at: UnixSeconds::new(NOW),
            lineage: [1; 16],
            history_lost: Some(UnixSeconds::new(NOW)),
        },
        marked_lost: true,
        settled: Vec::new(),
    };
    let preflight = WitnessPreflight {
        signing: None,
        here: crate::command::witness::WitnessHereKind::Own { lost: false },
        settled: Vec::new(),
        merge: Some(merge),
        witnessed: true,
        lost: true,
        lost_cause: None,
        rows: std::collections::BTreeMap::new(),
        past_bound: std::collections::BTreeMap::new(),
        dry_run: true,
    };
    assert_eq!(
        preflight.lines(),
        [
            "the copy of the archive holds the mark of a lost history, so the history of this \
             node is marked lost too: each zone at an apex with no row stops until `tadoru zone \
             witness accept` or `tadoru zone witness raise`",
            "a.test.: a new row from the copy, first 5, serial 5, fenced",
            "b.test.: first 1, serial 9, served, was first 1, serial 3, served, with the mark of a \
             spent history, so its zone stops until a reset",
            "c.test.: two histories meet, so the row comes in fenced: first 1, serial 9, fenced, \
             was first 1, serial 3, served",
            "d.test.: the copy holds serial 2147483650, at or past 2^31 from the first serial 0 \
             here, so the row stays at first 0, serial 3, fenced. Its secondaries can hold serial \
             2147483650: with the server stopped, run `tadoru zone witness reset d.test.`, then \
             `tadoru zone witness raise d.test. 1073741827`, and start the server until the zone \
             serves. Where it then serves a serial ahead of 2147483650, that is all. Else stop it, \
             run `tadoru zone witness reset d.test.` again and `tadoru zone witness raise d.test. \
             2147483651`, and start the server",
            "1 of the rows of the copy change nothing here",
        ]
    );
}

/// A node whose zone `example-test` has the scheme `scheme` and serves `serial`, through a first
/// start that seeds its row at F and W `serial`.
fn node_serving(scheme: &str, serial: u32) -> tempfile::TempDir {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let meta = crate::command::tests::ZONE_META.replace(
        "kind = \"primary\"\n",
        &format!("kind = \"primary\"\nserial = \"{scheme}\"\n"),
    );
    generation(
        &manager,
        "scheme",
        Payload::Batch(vec![
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content: meta,
            },
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
                content: ZONE_RECORDS.replace("( 1 3600", &format!("( {serial} 3600")),
            },
        ]),
        150,
    );
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    assert_eq!(served(&live, "example-test").0, serial);
    drop(manager);
    dir
}

/// The merge over `dir` of a copy whose one row is `example.test` at F and W `copied`, after the
/// row here takes the first serial `first`.
fn merged_past(
    dir: &tempfile::TempDir,
    first: u32,
    copied: u32,
) -> crate::command::witness::WitnessRestored {
    rusqlite::Connection::open(state_root(dir).join(state::STATE_FILE))
        .unwrap()
        .execute_batch(&format!("UPDATE witness SET first = {first}"))
        .unwrap();
    let there = tempfile::tempdir().unwrap();
    {
        let store = state::testing::witness(there.path()).unwrap();
        store
            .record(&[state::WitnessWrite::Serve(served_row(
                "example.test",
                copied,
            ))])
            .unwrap();
    }
    let copy_dir = tempfile::tempdir().unwrap();
    let copy = state::testing::witness_copy(there.path(), copy_dir.path()).unwrap();
    let control = ControlStore::open(&state_root(dir)).unwrap();
    WitnessRestore {
        signing: crate::command::witness::tests::RESTORE,
        state_root: &state_root(dir),
        ledger: &control,
        copy: Some(&copy),
        now: UnixSeconds::new(NOW + 10),
    }
    .merge()
    .unwrap()
}

/// The serial that `example-test` serves at a start over `dir` at `now`, where it serves, in the
/// order of the binary, as `start::a_start` runs it, with the wall clock of the moves at `wall`,
/// which a scheme of a clock reads.
fn start_serves(dir: &tempfile::TempDir, now: i64, wall: fn() -> i64) -> u32 {
    let live = Arc::new(Live::starting());
    let manager = Arc::new(
        ConfigManager::open(&roots_of(dir))
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.set_wall_clock_for_tests(wall);
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
    manager.adopt(UnixSeconds::new(now)).unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(now))
        .unwrap();
    replay(&manager, &live, true).unwrap();
    manager.witness().run_serial_moves(UnixSeconds::new(now));
    assert_eq!(stop_in(&live, "example-test"), Some(None), "{now}");
    let (serial, _) = served(&live, "example-test");
    serial
}

/// A copy whose W lies at or past the bound from the first serial here names a way out, and
/// following it with the server stopped serves the zone at a serial ahead of the copy, for each
/// scheme of the serial and across the wrap of 2^32. The zone serves its row at W. Exactly 2^31
/// past W, and 2^31 - 1 past it, one reset and one raise cannot pass the copy, so the way out
/// raises halfway and starts first. Under `unixtime` and `date`, a copy 2^31 - 2 past W one below
/// the clock of the first start: that start already serves ahead of the copy, and the way out stops
/// there, since a raise to the copy plus 1 would be behind the zone. The control: 5 past W, across
/// the wrap, takes one round. Breaks: one round at every distance, refused at 2^31 - 1 and 2^31; a
/// second round that does not look at the zone first, refused after the clock passed the copy.
#[test]
fn the_way_out_of_a_copy_past_the_bound_serves_the_zone_for_each_scheme() {
    // The starts, NOW + 30 and NOW + 100 by the wall clock too, and the clock that each scheme
    // reads at the first.
    let (first_start, last_start) = (NOW + 30, NOW + 100);
    let clock_of = |scheme: &str| match scheme {
        "unixtime" => Some(1_791_374_430_u32),
        "date" => Some(2_026_100_700_u32),
        _ => None,
    };
    for scheme in ["increment", "unixtime", "date"] {
        let mut cases = vec![
            (3_938_857_948_u32, 1_791_374_300_u32),
            (3_938_857_948, 1_791_374_299),
            (4_294_967_294, 3),
        ];
        if let Some(clock) = clock_of(scheme) {
            let copied = clock - 1;
            cases.push((copied.wrapping_add((1 << 31) + 2), copied));
        }
        for (witness, copied) in cases {
            let case = format!("{scheme} {witness} {copied}");
            let dir = node_serving(scheme, witness);
            let restored = merged_past(&dir, copied.wrapping_sub(1 << 31), copied);
            let row = &restored.merge.as_ref().unwrap().rows[0];
            assert_eq!(row.kind, state::MergeKind::TwoFirstsPastBound, "{case}");
            let gap = copied.wrapping_sub(witness);
            let two = gap >= (1 << 31) - 2;
            let (middle, past) = (witness.wrapping_add(1 << 30), copied.wrapping_add(1));
            let way_out = match two {
                false => format!(
                    "with the server stopped, run `tadoru zone witness reset example.test.`, then \
                     `tadoru zone witness raise example.test. {past}`, and start the server"
                ),
                true => format!(
                    "with the server stopped, run `tadoru zone witness reset example.test.`, then \
                     `tadoru zone witness raise example.test. {middle}`, and start the server \
                     until the zone serves. Where it then serves a serial ahead of {copied}, that \
                     is all. Else stop it, run `tadoru zone witness reset example.test.` again and \
                     `tadoru zone witness raise example.test. {past}`, and start the server"
                ),
            };
            let lines = restored.lines();
            assert!(
                lines.iter().any(|line| line.ends_with(&format!(
                    "Its secondaries can hold serial {copied}: {way_out}"
                ))),
                "{case}: {lines:?}"
            );
            stopped(&dir)
                .witness()
                .reset_witness("example.test.", "uid:1000", UnixSeconds::new(NOW + 20))
                .unwrap();
            let mut serial = None;
            if two {
                stopped(&dir)
                    .witness()
                    .raise_witness(
                        "example.test.",
                        Serial::new(middle),
                        None,
                        None,
                        "uid:1000",
                        UnixSeconds::new(NOW + 21),
                    )
                    .unwrap();
                let first = start_serves(&dir, first_start, || NOW + 30);
                // The case of a clock one past the copy: that start already serves ahead of it.
                assert_eq!(
                    Serial::new(first).is_ahead_of(Serial::new(copied)),
                    gap == (1 << 31) - 2,
                    "{case}: {first}"
                );
                if Serial::new(first).is_ahead_of(Serial::new(copied)) {
                    serial = Some(first);
                } else {
                    stopped(&dir)
                        .witness()
                        .reset_witness("example.test.", "uid:1000", UnixSeconds::new(NOW + 40))
                        .unwrap();
                }
            }
            let serial = match serial {
                Some(serial) => serial,
                None => {
                    stopped(&dir)
                        .witness()
                        .raise_witness(
                            "example.test.",
                            Serial::new(past),
                            None,
                            None,
                            "uid:1000",
                            UnixSeconds::new(NOW + 41),
                        )
                        .unwrap();
                    start_serves(&dir, last_start, || NOW + 100)
                }
            };
            assert!(
                Serial::new(serial).is_ahead_of(Serial::new(copied)),
                "{case}: {serial}"
            );
        }
    }
}

/// A witness here that does not read names its cause in the dry run. The run builds a new state
/// file, with the part made again with the mark of a lost history, so the merge says only that the
/// witness was lost. The control: a missing part names the mark with no store. Break: drop the
/// cause of the loss.
#[test]
fn a_witness_that_does_not_read_names_its_cause() {
    let (_other, copy) = copy_of(&served_node());
    for here in [Here::Damaged, Here::Missing] {
        let dir = node(here);
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        let state::WitnessHere::Lost { problem } =
            SerialWitness::read_at_restore(&state_root(&dir), &control).unwrap()
        else {
            panic!("a lost witness");
        };
        let (staged_dir, _staged) = ledger();
        let lines = dry(&dir, staged_dir.path(), &copy).unwrap().lines();
        assert!(
            lines[0].starts_with(&format!(
                "the serial witness of this node is lost: {problem}. The restore makes it again"
            )),
            "{lines:?}"
        );
        drop(control);
        let staged = tempfile::tempdir().unwrap();
        drop(super::restores::staged_ledger(&dir, staged.path()));
        let merged = super::restores::built(
            &dir,
            staged.path(),
            Some(&copy),
            NOW + 10,
            lost_at(NOW + 10),
        )
        .lines();
        if here == Here::Missing {
            assert!(problem.contains("no part stands"), "{problem}");
        }
        assert!(
            merged[0].starts_with("the serial witness of this node was lost, so the restore"),
            "{here:?}: {merged:?}"
        );
    }
}

/// A dry run that refuses says what the run would settle, and the preflight of the run that
/// refuses the same way says what it settled: the copy of another node holds an entry of the
/// command of this node with another intent. Break: give the refusal of a dry run the voice of the
/// run.
#[test]
fn a_refused_dry_run_says_what_it_would_settle() {
    let other = served_node();
    {
        let control = ControlStore::open(&state_root(&other)).unwrap();
        raised_by_hand(&other, &control, [4; 16], 9, NOW, true);
    }
    let (_copy_dir, copy) = copy_of(&other);
    let dir = node(Here::Landed);
    let (staged_dir, staged) = ledger();
    let refused = dry(&dir, staged_dir.path(), &copy).unwrap_err();
    assert!(
        matches!(
            refused.error,
            WitnessRestoreError::Merge(state::StoreError::WitnessCommandConflict { .. })
        ),
        "{refused}"
    );
    let lines = refused.lines();
    assert!(
        lines[0].starts_with("the restore would settle command 04040404"),
        "{lines:?}"
    );
    assert!(
        lines.last().unwrap().contains("Restore another archive"),
        "{lines:?}"
    );
    let control = ControlStore::open(&state_root(&dir)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let run = WitnessRestore {
        signing: crate::command::witness::tests::RESTORE,
        state_root: &state_root(&dir),
        ledger: &control,
        copy: Some(&copy),
        now: UnixSeconds::new(NOW + 10),
    }
    .preflight(&staged, false, scratch.path())
    .unwrap_err()
    .lines();
    assert!(
        run[0].starts_with("the restore settled command 04040404"),
        "{run:?}"
    );
}

/// A refusal of a dry run names the files of the node, and no path of its scratch copies: a
/// ledger of a newer build here. The control: the open of that ledger for the run names the same
/// file.
/// Break: give the error of the copies as it is.
#[test]
fn a_refused_dry_run_names_the_files_of_the_node() {
    let (_other, copy) = copy_of(&served_node());
    let dir = served_node();
    let file = state_root(&dir).join(state::STATE_FILE);
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute_batch("UPDATE schema_parts SET version = 999 WHERE part = 'control'")
        .unwrap();
    let (staged_dir, staged) = ledger();
    let scratch = tempfile::tempdir().unwrap();
    let refused = dry_run_at(
        &state_root(&dir),
        staged_dir.path(),
        Some(&copy),
        scratch.path(),
    )
    .unwrap_err()
    .to_string();
    let named = file.display().to_string();
    assert!(refused.contains(&named), "{refused}");
    assert!(
        !refused.contains(&scratch.path().display().to_string()),
        "{refused}"
    );
    drop(staged);
    let run = ControlStore::open(&state_root(&dir))
        .err()
        .expect("a ledger of a newer build")
        .to_string();
    assert!(run.contains(&named), "{run}");
}

/// An archive with no ledger keeps the ledger here, so the dry run takes one copy of it as both the
/// ledger here and the ledger that the restore leaves, as the run takes one file: for each kind of
/// witness here, and for a witness lost after its copy was taken with an open entry, the dry run
/// gives what the run gives. In that last case the preview settles the entry of the copy by the
/// audit row of the ledger here, with its intent. Break: take an empty ledger as the one that the
/// restore leaves, and the settle names no intent. A second copy of the same ledger gives the same
/// answer as one: the preflight reads nothing back of what it writes into the staged ledger.
#[test]
fn an_archive_with_no_ledger_takes_one_copy_of_the_ledger() {
    let other = served_node();
    for (here, lost_after) in EVERY
        .map(|here| (here, false))
        .into_iter()
        .chain([(Here::Landed, true)])
    {
        let dir = node(here);
        let (_copy_dir, copy) = match lost_after {
            true => copy_of(&dir),
            false => copy_of(&other),
        };
        let root = state_root(&dir);
        if lost_after {
            state::testing::witness_dropped(&root).unwrap();
        }
        let scratch = tempfile::tempdir().unwrap();
        let dry = dry_run_at(&root, &root, Some(&copy), scratch.path()).unwrap();
        let control = ControlStore::open(&root).unwrap();
        let run = WitnessRestore {
            signing: crate::command::witness::tests::RESTORE,
            state_root: &root,
            ledger: &control,
            copy: Some(&copy),
            now: UnixSeconds::new(NOW + 10),
        }
        .preflight(&control, false, tempfile::tempdir().unwrap().path())
        .unwrap();
        assert_eq!(
            (dry.here, dry.witnessed, dry.lost),
            (run.here, run.witnessed, run.lost),
            "{here:?}"
        );
        assert_eq!(dry.settled, run.settled, "{here:?}");
        assert_eq!(dry.merge, run.merge, "{here:?}");
        assert_eq!(dry.rows, run.rows, "{here:?}");
        if lost_after {
            let settled = &dry.merge.as_ref().unwrap().settled;
            assert!(
                settled.len() == 1 && settled[0].summary.is_some(),
                "{settled:?}"
            );
        }
    }
}

/// A reader whose every read fails, as a store of the node that a disk cannot read.
struct Unreadable;

impl std::io::Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the disk of the node does not read"))
    }
}

/// The copy of a store says which side failed: a read of the file of the node is `Read`, which the
/// dry run gives as a store of the node, and a write of the scratch copy is `Write`, which it gives
/// as no room. `/dev/full` stands for a full staging disk. Each case is the control of the other,
/// and a reader and a target that both work copy every byte. Break: take every failure of the copy
/// for the target, and the unreadable source is `Write`.
#[test]
fn a_copy_of_a_store_says_which_side_failed() {
    use super::super::restore::{CopyFailed, copy_bytes};
    let bytes = vec![7u8; 200_000];
    let mut copied = Vec::new();
    copy_bytes(&mut bytes.as_slice(), &mut copied).unwrap();
    assert_eq!(copied, bytes);
    let failed = copy_bytes(&mut Unreadable, &mut Vec::new()).unwrap_err();
    assert!(matches!(failed, CopyFailed::Read(_)), "{failed:?}");
    let mut full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let failed = copy_bytes(&mut bytes.as_slice(), &mut full).unwrap_err();
    assert!(
        matches!(&failed, CopyFailed::Write(error) if error.raw_os_error() == Some(28)),
        "{failed:?}"
    );
}

/// The place of the merge of the dry run that cannot be made is `Scratch`, as the copies are, since
/// the run with `--yes` makes no such place: here a file stands where it goes. The words name the
/// staging directory in the state root. The control: with room, the dry run passes. Break: give the
/// place of the merge as a store of the node, and it is `Store`.
#[test]
fn a_dry_run_with_no_place_for_its_merge_is_scratch() {
    let (_other, copy) = copy_of(&served_node());
    for room in [false, true] {
        let dir = served_node();
        let (staged_dir, _staged) = ledger();
        let scratch = tempfile::tempdir().unwrap();
        if !room {
            std::fs::write(scratch.path().join("merge"), "").unwrap();
        }
        let result = dry_run_at(
            &state_root(&dir),
            staged_dir.path(),
            Some(&copy),
            scratch.path(),
        );
        match room {
            true => {
                result.unwrap();
            }
            false => {
                let refused = result.unwrap_err();
                assert!(
                    matches!(refused.error, WitnessRestoreError::Scratch(_)),
                    "{refused}"
                );
                assert!(
                    refused.to_string().contains(
                        "could not write its scratch copies in the staging directory, a folder \
                         in the state root that the restore removes"
                    ),
                    "{refused}"
                );
            }
        }
    }
}

/// A write on the scratch copies of the dry run that finds no room, at the open of the copy of the
/// ledger, the settle and the two prunes, is `Scratch`, by the words of the system (os
/// error 28) and of SQLite ("database or disk is full"): the run with `--yes` writes on no copy.
/// The control: an error of the disk that is not a lack of room keeps its kind, `Store` or `Settle`
/// by the step, and so does no room at the settle of the preflight of the run, which writes on the
/// stores of the node. Break: map no write after the copies, and each case of no room keeps its
/// kind.
#[test]
fn a_write_on_the_copies_with_no_room_is_scratch() {
    use super::super::hooks::{FAULT_AT, Fault};
    use super::super::restore::Step;
    let (_other, copy) = copy_of(&served_node());
    for step in [
        Step::Open,
        Step::Settle,
        Step::PruneApplied,
        Step::PruneQuarantine,
    ] {
        for fault in [Fault::NoSpace, Fault::SqliteFull, Fault::Other] {
            let dir = served_node();
            let (staged_dir, _staged) = ledger();
            FAULT_AT.with(|at| at.set(Some((step, fault))));
            let refused = dry(&dir, staged_dir.path(), &copy).unwrap_err();
            assert_eq!(
                FAULT_AT.with(std::cell::Cell::get),
                None,
                "{step:?} {fault:?}"
            );
            let case = format!("{step:?} {fault:?}: {:?}", refused.error);
            match (fault, step, &refused.error) {
                (Fault::NoSpace | Fault::SqliteFull, _, WitnessRestoreError::Scratch(error)) => {
                    let words = match fault {
                        Fault::NoSpace => "(os error 28)",
                        _ => "database or disk is full",
                    };
                    assert!(error.to_string().contains(words), "{case}");
                }
                (Fault::Other, Step::Settle, WitnessRestoreError::Settle(_))
                | (Fault::Other, _, WitnessRestoreError::Store(_)) => {}
                _ => panic!("{case}"),
            }
        }
    }
    // The run writes on the stores of the node, so no room there keeps its kind.
    let dir = served_node();
    let root = state_root(&dir);
    let control = ControlStore::open(&root).unwrap();
    FAULT_AT.with(|at| at.set(Some((Step::Settle, Fault::NoSpace))));
    let refused = WitnessRestore {
        signing: crate::command::witness::tests::RESTORE,
        state_root: &root,
        ledger: &control,
        copy: Some(&copy),
        now: UnixSeconds::new(NOW + 10),
    }
    .preflight(&control, false, tempfile::tempdir().unwrap().path())
    .unwrap_err();
    assert!(
        matches!(refused.error, WitnessRestoreError::Settle(_)),
        "{:?}",
        refused.error
    );
}

/// Serve `apex` signed in the witness of the node `dir`, by a decision that is settled, and leave
/// the decision `open` of its signing owed.
fn signed_with_an_open_decision(dir: &tempfile::TempDir, apex: &str, open: &str) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let stands = row(&store.read_all().unwrap(), apex).unwrap().clone();
    let base = |serial, digest| {
        Some(state::BaseRow {
            serial,
            digest,
            digest_version: stands.digest_version,
        })
    };
    let next = Serial::new(stands.serial.value() + 1);
    let signed = state::SigningTarget {
        apex: stands.apex.clone(),
        zone_id: String::from("example-test"),
        base: base(stands.serial, stands.digest),
        row: state::TargetRow::Signed(state::NewRow {
            serial: next,
            digest: [9; 32],
            digest_version: stands.digest_version,
            expire: 3_600,
        }),
        fact: state::SignedFact::Set,
        ends_hold: None,
        source: Some([1; 32]),
        key_before: None,
        key_after: Some([2; 32]),
        frames: None,
        permission: None,
        retired_name: None,
    };
    let goes = state::SigningTarget {
        base: base(next, Some([9; 32])),
        row: state::TargetRow::Stays,
        fact: state::SignedFact::End,
        source: None,
        key_before: Some([2; 32]),
        key_after: None,
        permission: Some(state::Permission::Override([3; 16])),
        ..signed.clone()
    };
    // The revision that the generation replaces.
    let before = state::SigningBasis {
        active: Some(1),
        ..state::SigningBasis::default()
    };
    let decide = |command: &str, kind, target| {
        let command = tadoru_core::CommandId::new(command).unwrap();
        let new = state::NewDecision {
            command: command.clone(),
            kind,
            targets: vec![target],
        };
        store.decide(&new, &before, UnixSeconds::new(NOW)).unwrap();
        command
    };
    let done = decide("signs", state::DecisionKind::Keys, signed);
    let settled = store
        .settle(
            &done,
            std::slice::from_ref(&stands.apex),
            &before,
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert!(settled.is_ended());
    let kind = state::DecisionKind::Generation {
        revision: 2,
        before: Some(1),
    };
    decide(open, kind, goes);
}

/// The dry run gives the holds, the ended decisions and the mark of lost facts that the run then
/// gives, for each side that signed, with and without a copy of the archive. The facts are lost
/// where the witness here was, and where the archive has no copy. A node that never had a witness
/// and takes a readable copy lost none. Breaks: skip the step of the signing in the dry run or in
/// the run where no copy comes, and the cases with no copy differ. Mark the part of a new node as
/// one that a loss made, and the new node with a copy says that its facts are lost.
#[test]
fn the_dry_run_gives_the_holds_and_the_decisions_of_the_run() {
    let other = served_node();
    signed_with_an_open_decision(&other, "example.test", "of-the-archive");
    let (_other, copy) = copy_of(&other);
    let ids = |ended: &[state::EndedDecision]| {
        ended
            .iter()
            .map(|ended| (ended.side, ended.command.as_str().to_owned()))
            .collect::<Vec<_>>()
    };
    for (here, with_copy, ended, lost) in [
        (
            Here::Settles,
            true,
            vec!["of-this-node", "of-the-archive"],
            false,
        ),
        (Here::Settles, false, vec!["of-this-node"], true),
        (Here::Missing, true, vec!["of-the-archive"], true),
        (Here::Absent, true, vec!["of-the-archive"], false),
    ] {
        let case = format!("{here:?}, copy {with_copy}");
        let dir = node(here);
        if here == Here::Settles {
            signed_with_an_open_decision(&dir, "example.test", "of-this-node");
        }
        let copy = with_copy.then_some(&copy);
        let staged = tempfile::tempdir().unwrap();
        let ledger = staged_ledger(&dir, staged.path());
        let archived = tadoru_core::CommandId::new("of-the-archive").unwrap();
        let recorded = ledger
            .record(
                &archived,
                &tadoru_core::ChangeOrigin::Filesystem,
                "s",
                UnixSeconds::new(NOW),
            )
            .unwrap();
        assert!(
            matches!(recorded, state::Outcome::Recorded(revision) if revision.value() == 2),
            "the revision of the decision: {recorded:?}"
        );
        ledger.close().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let dry = dry_run_at(&state_root(&dir), staged.path(), copy, scratch.path()).unwrap();
        let planned = dry.signing.clone().expect("the restore leaves a witness");
        let sides = ended.iter().map(|&command| match command {
            "of-this-node" => (state::DecisionSide::Node, command.to_owned()),
            _ => (state::DecisionSide::Archive, command.to_owned()),
        });
        assert_eq!(ids(&planned.ended), sides.collect::<Vec<_>>(), "{case}");
        assert_eq!(planned.lost, lost, "{case}");
        assert_eq!(planned.held.len(), 1, "{case}: {planned:?}");
        assert_eq!(planned.held[0].apex, wire("example.test"), "{case}");

        let run = built(
            &dir,
            staged.path(),
            copy,
            NOW + 10,
            dry.decision(UnixSeconds::new(NOW + 10)),
        );
        assert_eq!(run.signing.as_ref(), Some(&planned), "{case}");
        let rows = state::testing::witness(&state_root(&dir))
            .unwrap()
            .read_all()
            .unwrap();
        assert_eq!(rows.signing.holds, planned.held, "{case}");
        assert_eq!(rows.signing.lost.is_some(), lost, "{case}");

        let (plan, said) = (dry.lines(), run.lines());
        assert!(
            plan.contains(&String::from(
                "example.test.: the zone will be held and answers SERVFAIL, with no key file"
            )),
            "{case}: {plan:?}"
        );
        assert!(
            said.contains(&String::from(
                "example.test.: the zone is held and answers SERVFAIL, with no key file"
            )),
            "{case}: {said:?}"
        );
        let facts = "it is not known which zones were served signed before, so the facts of the \
                     signing";
        assert_eq!(
            plan.contains(&format!("{facts} will be marked as lost")),
            lost
        );
        assert_eq!(said.contains(&format!("{facts} are marked as lost")), lost);
        for command in ended {
            let side = match command {
                "of-this-node" => "this node",
                _ => "the archive",
            };
            let open = format!("the open decision {command} of {side} about signing");
            assert!(
                plan.contains(&format!(
                    "{open} will end, and the rest of its work is cancelled"
                )),
                "{case}: {plan:?}"
            );
            assert!(
                said.contains(&format!(
                    "{open} ended, and the rest of its work is cancelled"
                )),
                "{case}: {said:?}"
            );
        }
    }
}

/// A hold of a zone that was never served signed, as for a key file that changed before its first
/// signed version, prints no cause in the dry run and in the run. Break: say that each held zone was
/// served signed.
#[test]
fn a_zone_that_was_never_served_signed_prints_its_hold_alone() {
    let dir = node(Here::Settles);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let hold = state::NewHold {
        apex: wire("example.test"),
        word: state::HoldWord::Node,
    };
    store
        .hold(
            &[hold],
            state::HoldCause::KeyFile,
            &state::SigningBasis::default(),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(store);
    let staged = tempfile::tempdir().unwrap();
    staged_ledger(&dir, staged.path()).close().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let dry = dry_run_at(&state_root(&dir), staged.path(), None, scratch.path()).unwrap();
    let run = built(
        &dir,
        staged.path(),
        None,
        NOW + 10,
        dry.decision(UnixSeconds::new(NOW + 10)),
    );
    for (lines, verb) in [(dry.lines(), "will be"), (run.lines(), "is")] {
        let of_zone: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains("SERVFAIL"))
            .collect();
        assert_eq!(
            of_zone,
            [&format!(
                "example.test.: the zone {verb} held and answers SERVFAIL, with no key file"
            )]
        );
    }
}
