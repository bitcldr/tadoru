use super::*;

fn timed(ttl: u32, off: bool, at: i64) -> Timed {
    Timed::new(ttl, Switch::from_off(off), UnixSeconds::new(at)).unwrap()
}

fn point(n: u8) -> TimesPoint {
    TimesPoint {
        version: [n; 16],
        revision: Revision::new(u64::from(n)),
        record: [n; 32],
        files: [n.wrapping_add(1); 32],
        head: match n % 2 {
            0 => TimesHead::Files,
            _ => TimesHead::Journal {
                id: [n; 16],
                sequence: u64::from(n) * 7,
            },
        },
    }
}

fn start(root: &Path) -> TimesStart {
    RecordTimes::open_at_start(root).unwrap()
}

/// A store with two zones: `a` with two rows, `b` with one.
fn written(root: &Path) -> BTreeMap<String, ZoneTimes> {
    let store = start(root).store;
    let a = [
        ([1; 32], timed(300, false, 10)),
        ([2; 32], timed(0, true, 20)),
    ];
    store
        .write("a", TimesWrite::Whole { rows: &a }, &point(1))
        .unwrap();
    let b = [([3; 32], timed(MAX_TTL, false, MAX_TIME.value()))];
    store
        .write("b", TimesWrite::Whole { rows: &b }, &point(2))
        .unwrap();
    store.read_all().unwrap()
}

fn raw(root: &Path) -> Connection {
    Connection::open(root.join(FILE)).unwrap()
}

/// A deleted zone leaves no digest of its rows in the file: FAST zeroes the cells that the delete
/// drops, inside the page that the other zone keeps in use. The store holds no
/// secret, so the pages that a delete frees keep their bytes. Break: open it with the default of
/// SQLite, and the digest stays in the free space of the page.
#[test]
fn a_deleted_zone_leaves_no_digest_in_the_file() {
    let root = tempfile::tempdir().unwrap();
    let marker = [0xA5; 32];
    {
        let store = start(root.path()).store;
        let set: i64 = store
            .lock()
            .query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap();
        assert_eq!(set, 2);
        let a = [(marker, timed(300, false, 10))];
        store
            .write("a", TimesWrite::Whole { rows: &a }, &point(1))
            .unwrap();
        let b = [([3; 32], timed(300, false, 10))];
        store
            .write("b", TimesWrite::Whole { rows: &b }, &point(2))
            .unwrap();
        store.delete_zone("a").unwrap();
    }
    // The close folds the log into the file, so the file holds the newest version of each page.
    let bytes = std::fs::read(root.path().join(FILE)).unwrap();
    assert!(!bytes.windows(32).any(|window| window == marker));
    assert_eq!(written_zones(root.path()), ["b"]);
}

/// A start that reads a store that is there opens it through the read of the whole store, and that
/// open zeroes the cells that a delete drops too. Break: open it there with the default
/// of SQLite.
#[test]
fn a_second_start_zeroes_the_cells_that_it_drops() {
    let root = tempfile::tempdir().unwrap();
    drop(start(root.path()));
    let again = start(root.path());
    assert_eq!(again.found, TimesFound::Read);
    let set: i64 = again
        .store
        .lock()
        .query_row("PRAGMA secure_delete", [], |row| row.get(0))
        .unwrap();
    assert_eq!(set, 2);
}

/// The zones of the store under `root`, as a start reads them.
fn written_zones(root: &Path) -> Vec<String> {
    start(root).zones.into_keys().collect()
}

/// Run `case` on the store of `root` with the checks of its schema and its keys off.
fn unchecked(root: &Path, case: &str) {
    let connection = raw(root);
    connection
        .execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF;")
        .unwrap();
    connection.execute_batch(case).unwrap();
}

/// The schema refuses each value that the read refuses, so only a damaged page holds one.
/// Breaks: drop a `CHECK` or `STRICT` from the migration.
#[test]
fn the_schema_refuses_each_value_that_the_read_refuses() {
    let cases = [
        "UPDATE times SET digest = zeroblob(31) WHERE zone = 'b'",
        "UPDATE times SET ttl = 2147483648",
        "UPDATE times SET ttl = -1",
        "UPDATE times SET off = 2",
        "UPDATE times SET at = 0",
        "UPDATE times SET at = 253402300800",
        "UPDATE times SET at = 'soon'",
        "UPDATE points SET journal = zeroblob(15) WHERE zone = 'a'",
        "UPDATE points SET journal = NULL WHERE zone = 'a'",
        "UPDATE points SET revision = -1",
        "UPDATE points SET sequence = -1",
        "UPDATE points SET version = 'v'",
        "UPDATE points SET record = zeroblob(31)",
        "UPDATE points SET files = zeroblob(33)",
        "UPDATE points SET zone = 'A-Zone' WHERE zone = 'b'",
        "UPDATE points SET zone = '' WHERE zone = 'b'",
        "INSERT INTO times (zone, digest, ttl, off, at) VALUES ('c', zeroblob(32), 1, 0, 1)",
    ];
    for case in cases {
        let root = tempfile::tempdir().unwrap();
        written(root.path());
        let connection = raw(root.path());
        connection
            .execute_batch("PRAGMA foreign_keys = ON")
            .unwrap();
        assert!(connection.execute_batch(case).is_err(), "{case}");
    }
}

/// What the test leaves under each name of `DAMAGED_FILE`.
fn damaged(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(DAMAGED_FILE))
        .collect();
    names.sort();
    names
}

/// Rows and points read back as written, by a delta, a whole write, a move of points and a
/// delete. Breaks: drop the delete of `deleted`, or the cascade of the rows of a zone.
#[test]
fn a_write_reads_back_at_the_next_start() {
    let root = tempfile::tempdir().unwrap();
    let mut expected = written(root.path());
    let store = start(root.path()).store;
    let set = [([4; 32], timed(60, false, 30))];
    store
        .write(
            "a",
            TimesWrite::Delta {
                set: &set,
                deleted: &[[2; 32]],
            },
            &point(3),
        )
        .unwrap();
    store
        .move_points(&["a", "c"], Revision::new(9), [9; 32])
        .unwrap();
    store.delete_zone("b").unwrap();
    drop(store);
    let a = expected.get_mut("a").unwrap();
    a.rows.remove(&[2; 32]);
    a.rows.insert([4; 32], timed(60, false, 30));
    a.point = TimesPoint {
        revision: Revision::new(9),
        record: [9; 32],
        ..point(3)
    };
    expected.remove("b");
    let again = start(root.path());
    assert_eq!(again.found, TimesFound::Read);
    assert_eq!(again.zones, expected);
}

/// A write that a column cannot hold is refused with nothing written.
#[test]
fn a_write_out_of_range_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let store = start(root.path()).store;
    let rows = [([1; 32], timed(1, false, 1))];
    let write = TimesWrite::Whole { rows: &rows };
    assert!(store.write("Not-A-Zone", write, &point(1)).is_err());
    let far = TimesPoint {
        revision: Revision::new(u64::MAX),
        ..point(1)
    };
    assert!(store.write("a", write, &far).is_err());
    assert!(store.read_all().unwrap().is_empty());
    assert_eq!(
        Timed::new(MAX_TTL + 1, Switch::On, UnixSeconds::new(1)),
        None
    );
    assert_eq!(Timed::new(1, Switch::On, UnixSeconds::new(0)), None);
    assert_eq!(
        Timed::new(1, Switch::On, UnixSeconds::new(MAX_TIME.value() + 1)),
        None
    );
}

/// Each value that the checks refuse makes the whole store damaged: it moves aside, the start
/// gives no row, and the new store reads. A second damage takes the second name. The values go in
/// with the checks of the schema off, as a damaged page holds them. Breaks: drop any one check of
/// `point_of`, `row_of` or `read_whole`.
#[test]
fn a_value_that_fails_a_check_damages_the_whole_store() {
    let cases = [
        "UPDATE times SET digest = zeroblob(31) WHERE zone = 'b'",
        "UPDATE times SET ttl = 2147483648",
        "UPDATE times SET off = 2",
        "UPDATE times SET at = 0",
        "UPDATE times SET at = 253402300800",
        "UPDATE points SET journal = zeroblob(15) WHERE zone = 'a'",
        "UPDATE points SET journal = NULL WHERE zone = 'a'",
        "UPDATE points SET revision = -1",
        "PRAGMA foreign_keys = OFF; UPDATE points SET zone = 'A-Zone' WHERE zone = 'b'",
        "PRAGMA foreign_keys = OFF; DELETE FROM points WHERE zone = 'a'",
        "INSERT INTO schema_version (version) VALUES (2)",
        "DROP TABLE schema_version",
        "PRAGMA application_id = 7",
    ];
    for (n, case) in cases.iter().enumerate() {
        let root = tempfile::tempdir().unwrap();
        written(root.path());
        unchecked(root.path(), case);
        let again = start(root.path());
        assert!(
            matches!(&again.found, TimesFound::Damaged { moved, .. } if !moved.is_empty()),
            "case {n}: {case}: {:?}",
            again.found
        );
        assert!(again.zones.is_empty(), "case {n}: {case}");
        assert!(again.store.read_all().unwrap().is_empty(), "case {n}");
        drop(again);
        written(root.path());
        unchecked(root.path(), case);
        assert!(matches!(
            start(root.path()).found,
            TimesFound::Damaged { .. }
        ));
        assert_eq!(
            damaged(root.path()).first().map(String::as_str),
            Some(DAMAGED_FILE)
        );
        assert!(
            damaged(root.path()).contains(&format!("{DAMAGED_FILE}.2")),
            "case {n}"
        );
    }
}

/// A file that is no database, and a store whose pages fail the quick check, are damage.
#[test]
fn a_file_that_does_not_read_is_damage() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join(FILE),
        b"no database at all, not even close",
    )
    .unwrap();
    assert!(matches!(
        start(root.path()).found,
        TimesFound::Damaged { .. }
    ));

    let root = tempfile::tempdir().unwrap();
    let rows: Vec<([u8; 32], Timed)> = (0..2000u32)
        .map(|n| {
            (
                blake3::hash(&n.to_le_bytes()).into(),
                timed(n, false, 1 + i64::from(n)),
            )
        })
        .collect();
    start(root.path())
        .store
        .write("a", TimesWrite::Whole { rows: &rows }, &point(1))
        .unwrap();
    let path = root.path().join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() > 4096 * 4);
    bytes[4096 * 2..4096 * 3].fill(0x5a);
    std::fs::write(&path, bytes).unwrap();
    let again = start(root.path());
    assert!(
        matches!(again.found, TimesFound::Damaged { .. }),
        "{:?}",
        again.found
    );
    assert!(again.zones.is_empty());
}

/// A crash after each step of the move aside and of the remake: the next start opens no damaged
/// file as the store, no new store beside an old `-wal`, gives no time, and leaves every old file
/// under a name of `DAMAGED_FILE`. Breaks: move the `-wal` before the file, or open a store at a
/// start that finds a `-wal` with no file.
#[test]
fn a_crash_at_each_step_of_the_move_gives_no_time() {
    for step in [Step::File, Step::Wal, Step::Shm, Step::Journal, Step::Built] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(FILE);
        let [wal, shm, journal] = sides(&path);
        std::fs::write(&path, b"damaged").unwrap();
        let sides = (wal.clone(), shm.clone(), journal.clone());
        BEFORE_MOVE.with(|before| {
            *before.borrow_mut() = Some(Box::new(move || {
                std::fs::write(&sides.0, b"an old log").unwrap();
                std::fs::write(&sides.1, b"an old index").unwrap();
                std::fs::write(&sides.2, b"an old journal").unwrap();
            }));
        });
        STOP_AFTER.with(|stop| stop.set(Some(step)));
        assert!(RecordTimes::open_at_start(root.path()).is_err(), "{step:?}");
        let again = start(root.path());
        assert!(again.zones.is_empty(), "{step:?}");
        assert_ne!(again.found, TimesFound::Read, "{step:?}");
        assert!(!stands(&root.path().join(NEW_FILE)), "{step:?}");
        let kept: Vec<Vec<u8>> = damaged(root.path())
            .iter()
            .map(|name| std::fs::read(root.path().join(name)).unwrap())
            .collect();
        for old in [
            &b"damaged"[..],
            b"an old log",
            b"an old index",
            b"an old journal",
        ] {
            assert!(kept.iter().any(|kept| kept == old), "{step:?}");
        }
        assert_ne!(std::fs::read(&path).unwrap(), b"damaged");
        assert!(!std::fs::read(&wal).is_ok_and(|log| log == b"an old log"));
        assert!(!stands(&journal), "{step:?}");
        again
            .store
            .write("a", TimesWrite::Whole { rows: &[] }, &point(1))
            .unwrap();
    }
}

/// A `-wal` that holds rows of another store, left with no store, as a restore that a crash cut
/// between its deletes leaves: the start moves it aside before it opens a new store, so none of
/// its rows comes back. Breaks: make the new store with the `-wal` in place.
#[test]
fn a_log_with_no_store_is_moved_aside_before_the_new_store_opens() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(FILE);
    let [wal, ..] = sides(&path);
    let store = start(root.path()).store;
    let rows = [([7; 32], timed(5, false, 5))];
    store
        .write("a", TimesWrite::Whole { rows: &rows }, &point(1))
        .unwrap();
    let log = std::fs::read(&wal).unwrap();
    assert!(!log.is_empty());
    drop(store);
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&wal, &log).unwrap();
    let again = start(root.path());
    assert!(matches!(&again.found, TimesFound::Orphans { moved } if moved.len() == 1));
    assert!(again.zones.is_empty());
    assert!(again.store.read_all().unwrap().is_empty());
}

/// A `-journal` with no store, as a switch of the journal mode that a crash cut short leaves, is
/// moved aside before the new store opens, so SQLite replays none of it there. Breaks: leave
/// `-journal` out of `sides`.
#[test]
fn a_journal_with_no_store_is_moved_aside() {
    let root = tempfile::tempdir().unwrap();
    let [.., journal] = sides(&root.path().join(FILE));
    std::fs::write(&journal, b"a hot journal of another store").unwrap();
    let again = start(root.path());
    assert!(matches!(&again.found, TimesFound::Orphans { moved } if moved.len() == 1));
    assert!(!stands(&journal));
    assert!(again.zones.is_empty());
}

/// A store that does not read for a cause outside the file, here its permissions, stays where it
/// is with its bytes, and the start answers an error and moves nothing. Breaks: read every error
/// of the open as damage.
#[test]
fn a_store_that_cannot_be_opened_stays_in_place() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let path = root.path().join(FILE);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let refused = RecordTimes::open_at_start(root.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(refused.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(damaged(root.path()).is_empty());
    assert_eq!(start(root.path()).found, TimesFound::Read);
}

/// A run of writes in a seeded order gives the rows of the final set, read back by a start.
/// Breaks: let a whole write keep a row of the zone, or a delta set a row of another zone.
#[test]
fn a_run_of_writes_gives_the_rows_of_the_final_set() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let root = tempfile::tempdir().unwrap();
    let store = start(root.path()).store;
    let mut model: BTreeMap<String, ZoneTimes> = BTreeMap::new();
    for _ in 0..400 {
        let zone = ["a", "b", "c"][usize::try_from(next(3)).unwrap()];
        let p = point(u8::try_from(next(5)).unwrap());
        let rows: Vec<([u8; 32], Timed)> = (0..next(4))
            .map(|_| {
                let digest = [u8::try_from(next(8)).unwrap(); 32];
                (
                    digest,
                    timed(
                        u32::try_from(next(3)).unwrap(),
                        next(2) == 1,
                        1 + i64::try_from(next(9)).unwrap(),
                    ),
                )
            })
            .collect();
        let deleted: Vec<[u8; 32]> = (0..next(3))
            .map(|_| [u8::try_from(next(8)).unwrap(); 32])
            .collect();
        match next(5) {
            1 => {
                store.delete_zone(zone).unwrap();
                model.remove(zone);
            }
            2 => {
                // A zone with no point stays with none.
                store
                    .move_points(&[zone], Revision::new(4), [4; 32])
                    .unwrap();
                if let Some(times) = model.get_mut(zone) {
                    times.point.revision = Revision::new(4);
                    times.point.record = [4; 32];
                }
            }
            whole => {
                let entry = model.entry(zone.to_owned()).or_insert_with(|| ZoneTimes {
                    point: p,
                    rows: HashMap::new(),
                });
                let write = match whole {
                    0 => {
                        entry.rows.clear();
                        TimesWrite::Whole { rows: &rows }
                    }
                    _ => {
                        for digest in &deleted {
                            entry.rows.remove(digest);
                        }
                        TimesWrite::Delta {
                            set: &rows,
                            deleted: &deleted,
                        }
                    }
                };
                store.write(zone, write, &p).unwrap();
                entry.rows.extend(rows.iter().copied());
                entry.point = p;
            }
        }
    }
    drop(store);
    let again = start(root.path());
    assert_eq!(again.found, TimesFound::Read);
    assert_eq!(again.zones, model);
}

/// Bytes of the file changed at seeded places, as a damaged disk leaves them: each start answers,
/// never panics, and gives only rows that pass the checks of their types.
#[test]
fn a_start_over_damaged_bytes_never_panics() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    for _ in 0..40 {
        let root = tempfile::tempdir().unwrap();
        written(root.path());
        let path = root.path().join(FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        for _ in 0..8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = usize::try_from(seed % u64::try_from(bytes.len()).unwrap()).unwrap();
            bytes[at] ^= u8::try_from(seed >> 56).unwrap() | 1;
        }
        std::fs::write(&path, bytes).unwrap();
        let again = start(root.path());
        // A store that reads gives what the checks let through: at most the two zones and three
        // rows written, each a value of its range. A flip inside a value that keeps every rule can
        // change it, as in every SQLite store of this server. Any other start gives no row.
        match again.found {
            TimesFound::Read => {
                assert!(again.zones.len() <= 2);
                assert!(
                    again
                        .zones
                        .values()
                        .map(|times| times.rows.len())
                        .sum::<usize>()
                        <= 3
                );
                for (zone, times) in &again.zones {
                    assert!(valid_zone(zone));
                    for timed in times.rows.values() {
                        assert!(Timed::new(timed.ttl(), timed.switch(), timed.at()).is_some());
                    }
                }
            }
            _ => assert!(again.zones.is_empty()),
        }
    }
}

#[test]
fn the_switch_of_a_row_is_the_off_flag_that_it_reads_back() {
    let on = Timed::new(300, Switch::On, UnixSeconds::new(5)).unwrap();
    let off = Timed::new(300, Switch::Off, UnixSeconds::new(5)).unwrap();
    assert!(!on.off() && off.off());
    assert_eq!((on.switch(), off.switch()), (Switch::On, Switch::Off));
    assert_eq!(Switch::from_off(false), Switch::On);
    assert_eq!(Switch::from_off(true), Switch::Off);
    assert_ne!(on, off);
}

thread_local! {
    /// The state of the transaction of each write of the times on this thread, right after its
    /// begin and before its first statement.
    static BEGAN: std::cell::RefCell<Vec<rusqlite::TransactionState>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The hook of [`RecordTimes::write`] right after its begin.
pub(super) fn began(transaction: &rusqlite::Transaction<'_>) {
    let state = transaction
        .transaction_state(None::<&str>)
        .expect("the state of the transaction");
    BEGAN.with(|began| began.borrow_mut().push(state));
}

/// The write of the times holds the write lock of the file from its begin, before its first
/// statement. A deferred begin holds no lock until a statement takes one, and a write that reads
/// first then fails with no wait where another writer of the file commits between the two.
#[test]
fn a_write_holds_the_write_lock_from_its_begin() {
    let dir = tempfile::tempdir().unwrap();
    let store = start(dir.path()).store;
    BEGAN.with(|began| began.borrow_mut().clear());
    let rows = [([1; 32], timed(300, false, 10))];
    store
        .write("a", TimesWrite::Whole { rows: &rows }, &point(1))
        .unwrap();
    store
        .write(
            "a",
            TimesWrite::Delta {
                set: &rows,
                deleted: &[],
            },
            &point(2),
        )
        .unwrap();
    let began = BEGAN.with(|began| began.borrow().clone());
    assert_eq!(
        began,
        [rusqlite::TransactionState::Write; 2],
        "each write holds the write lock from its begin"
    );
}
