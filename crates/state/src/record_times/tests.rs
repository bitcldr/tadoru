//! The tests of the part `record_times`: its writes, the checks of its rows, and the write queue
//! of each write. The open of the state file at a start, which checks and salvages the part, has
//! its own tests (`state_file::tests`).

use super::*;
use crate::state_file::open_at_start;

fn timed(ttl: u32, off: bool, at: i64) -> Timed {
    Timed::new(ttl, Switch::from_off(off), UnixSeconds::new(at)).unwrap()
}

pub(crate) fn point(n: u8) -> TimesPoint {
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

/// The part under `root`, opened as a start opens it: the open of the state file, then the part.
pub(crate) fn start(root: &Path) -> TimesStart {
    open_at_start(root, &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
}

/// A part with two zones: `a` with two rows, `b` with one.
pub(crate) fn written(root: &Path) -> BTreeMap<String, ZoneTimes> {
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

/// A connection to the state file under `root` with no authorizer, as a damaged disk or another
/// program reaches it.
pub(crate) fn raw(root: &Path) -> Connection {
    Connection::open(root.join(sqlite_base::part::FILE)).unwrap()
}

/// A deleted zone leaves no digest of its rows in the file: `secure_delete = ON` zeroes the cells
/// that the delete drops, inside the page that the other zone keeps in use, and the pages that it
/// frees. Break: open the part with `secure_delete` off, and the digest stays in the free space of
/// the page.
#[test]
fn a_deleted_zone_leaves_no_digest_in_the_file() {
    let root = tempfile::tempdir().unwrap();
    let marker = [0xA5; 32];
    {
        let store = start(root.path()).store;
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
    let bytes = std::fs::read(root.path().join(sqlite_base::part::FILE)).unwrap();
    assert!(!bytes.windows(32).any(|window| window == marker));
    assert_eq!(written_zones(root.path()), ["b"]);
}

/// The zones of the part under `root`, as a start reads them.
fn written_zones(root: &Path) -> Vec<String> {
    start(root).zones.into_keys().collect()
}

/// Run `case` on the state file of `root` with the checks of its schema and its keys off.
pub(crate) fn unchecked(root: &Path, case: &str) {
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
    /// begin and before its first statement, and the instant of it.
    static BEGAN: std::cell::RefCell<Vec<(rusqlite::TransactionState, std::time::Instant)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// How long each write of the times on this thread holds its transaction after its begin.
    static HOLD: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// The hook of each write of the times right after its begin: it notes the state of the
/// transaction and the instant, and holds the transaction for the time that the test asks.
pub(super) fn began(transaction: &rusqlite::Transaction<'_>) {
    let state = transaction
        .transaction_state(None::<&str>)
        .expect("the state of the transaction");
    BEGAN.with(|began| {
        began.borrow_mut().push((state, std::time::Instant::now()));
    });
    std::thread::sleep(HOLD.with(std::cell::Cell::get));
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
    let began: Vec<_> =
        BEGAN.with(|began| began.borrow().iter().map(|(state, _)| *state).collect());
    assert_eq!(
        began,
        [rusqlite::TransactionState::Write; 2],
        "each write holds the write lock from its begin"
    );
}

/// The longest that a test in a child process may run: only a hang meets it.
pub(crate) const HANG: std::time::Duration = std::time::Duration::from_secs(120);

/// Run the test `name` of this binary again in a child process of its own, with `variable` set, so
/// it holds the write queue of a process and its long slot with no other test beside it. The test
/// ends the child after [`HANG`].
pub(crate) fn in_a_child(name: &str, variable: &str) {
    let child = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(variable, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the child test");
    let pid = child.id();
    let (ended, has_ended) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = ended.send(child.wait_with_output());
    });
    let output = match has_ended.recv_timeout(HANG) {
        Ok(output) => output.expect("the output of the child"),
        Err(_) => {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            let _ = waiter.join();
            panic!("the child test {name} ran past {HANG:?}");
        }
    };
    waiter.join().expect("the waiter of the child");
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && out.contains("1 passed"),
        "{out}\n{err}"
    );
}

/// The variable that runs [`a_write_behind_a_writer_in_the_queue_fails_at_its_deadline`] in its
/// child process.
const QUEUE_CHILD: &str = "TADORU_TEST_TIMES_QUEUE_CHILD";

/// A write of the times behind another writer that holds its place in the write queue of the
/// process fails "in the write queue" at its deadline, and writes nothing; once the place is free,
/// the same write passes. Break: write the times outside the queue, and the write passes at once.
#[test]
fn a_write_behind_a_writer_in_the_queue_fails_at_its_deadline() {
    if std::env::var_os(QUEUE_CHILD).is_none() {
        in_a_child(
            "record_times::tests::a_write_behind_a_writer_in_the_queue_fails_at_its_deadline",
            QUEUE_CHILD,
        );
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let store = start(root.path()).store;
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        WriteQueue::of_the_process()
            .ask()
            .write(&mut other, |_| {
                entered.send(()).unwrap();
                released.recv_timeout(HANG).unwrap();
                Ok(())
            })
            .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap();
    let rows = [([1; 32], timed(300, false, 10))];
    let delta = TimesWrite::Delta {
        set: &rows,
        deleted: &[],
    };
    let asked = std::time::Instant::now();
    let refused = store.write("a", delta, &point(1)).unwrap_err().to_string();
    let waited = asked.elapsed();
    assert!(refused.contains("in the write queue"), "{refused}");
    assert!(
        waited >= sqlite_base::write::WRITE_WAIT - std::time::Duration::from_millis(100),
        "{waited:?}"
    );
    assert!(
        store.read_all().unwrap().is_empty(),
        "the write wrote nothing"
    );
    release.send(()).unwrap();
    holder.join().unwrap();
    store.write("a", delta, &point(1)).unwrap();
    assert_eq!(store.read_all().unwrap()["a"].rows.len(), 1);
}

/// The variable that runs [`a_whole_write_of_the_times_takes_the_long_slot`] in its child process.
const SLOT_CHILD: &str = "TADORU_TEST_TIMES_SLOT_CHILD";

/// The whole write of the times is a long write: a second whole write right after it begins only
/// after the gap of the first, its hold, while two delta writes go one after the other. Break: run
/// the whole write as a short write, and the second begins at once.
#[test]
fn a_whole_write_of_the_times_takes_the_long_slot() {
    if std::env::var_os(SLOT_CHILD).is_none() {
        in_a_child(
            "record_times::tests::a_whole_write_of_the_times_takes_the_long_slot",
            SLOT_CHILD,
        );
        return;
    }
    let hold = std::time::Duration::from_secs(1);
    let root = tempfile::tempdir().unwrap();
    let store = start(root.path()).store;
    let rows = [([1; 32], timed(300, false, 10))];
    // The gap after each pair of writes, from the end of the first to the begin of the second.
    let gap = |write: TimesWrite<'_>| {
        BEGAN.with(|began| began.borrow_mut().clear());
        HOLD.with(|held| held.set(hold));
        store.write("a", write, &point(1)).unwrap();
        let ended = std::time::Instant::now();
        HOLD.with(|held| held.set(std::time::Duration::ZERO));
        store.write("a", write, &point(2)).unwrap();
        let began = BEGAN.with(|began| began.borrow()[1].1);
        began.saturating_duration_since(ended)
    };
    let delta = gap(TimesWrite::Delta {
        set: &rows,
        deleted: &[],
    });
    let whole = gap(TimesWrite::Whole { rows: &rows });
    assert!(whole >= hold / 2, "the whole writes: {whole:?}");
    assert!(delta < hold / 2, "the delta writes: {delta:?}");
}

/// A read of the times that reaches the end of a file whose header counts more is damage of the
/// part, and a read that the disk fails is not. The check of the part meets every cut of the part
/// first, since `integrity_check` reads each key of its tables, so this holds the second guard of
/// the read of the rows. Break: leave `SQLITE_IOERR_SHORT_READ` out of `Unread::of`.
#[test]
fn a_read_of_the_times_past_the_end_of_the_file_is_damage() {
    let failure = |code| {
        super::Unread::of(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        ))
    };
    assert!(matches!(
        failure(rusqlite::ffi::SQLITE_IOERR_SHORT_READ),
        super::Unread::Damaged(_)
    ));
    assert!(matches!(
        failure(rusqlite::ffi::SQLITE_IOERR_READ),
        super::Unread::Failed(_)
    ));
}
