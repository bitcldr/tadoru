//! The writes of the ledger in the write queue of the process: each write behind another writer
//! fails at its deadline and writes nothing, the long writes take the long slot, and the close cuts
//! the log in the queue.

#![allow(clippy::unwrap_used)]

use std::cell::{Cell, RefCell};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use sqlite_base::write::{WRITE_WAIT, WriteQueue};
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use super::ControlStore;
use crate::error::StoreError;
use crate::record_times::tests::HANG;
use crate::{
    AcmeAction, AcmeEntry, AcmeTxt, AnswerBody, AuditState, FreezeRead, FreezeStating,
    JournalBases, JournalCommand, JournalPlace, LedgerFrame, RecordClass, RecordKey, RecordKind,
    RecordLimits, RecordRequest, RecordSettlement, RecordStart, Replacement, Stated, StatedOn,
    WitnessCommandKind,
};

/// An act that a test runs on its thread before a step of the give-back.
type Act = Box<dyn FnOnce()>;

thread_local! {
    /// When each write of the ledger on this thread began, right after its begin.
    static BEGAN: RefCell<Vec<Instant>> = const { RefCell::new(Vec::new()) };
    /// How long each write of the ledger on this thread holds its transaction after its begin.
    static HOLD: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    /// Each step of the give-back after migration 23 on this thread, with the instant of its end.
    static GIVEN: RefCell<Vec<(GiveBack, Instant)>> = const { RefCell::new(Vec::new()) };
    /// Where a write of the ledger on this thread tells the test that it takes its place in the
    /// queue, with the file of the state of the thread where the system has one.
    static ASKED: RefCell<Option<Sender<Option<PathBuf>>>> = const { RefCell::new(None) };
    /// The acts that a test runs on this thread right before the first ask of a step of each kind.
    static BEFORE: RefCell<Vec<(GiveBack, Act)>> = const { RefCell::new(Vec::new()) };
}

/// The hook of each write of the ledger right after its begin: it notes the instant, and holds the
/// transaction for the time that the test asks.
pub(super) fn began() {
    BEGAN.with(|began| began.borrow_mut().push(Instant::now()));
    std::thread::sleep(HOLD.with(Cell::get));
}

/// The hook of each write of the ledger right before `Ask::write` takes its place in the queue:
/// it sends the file of the state of the thread, so the test sees the thread wait.
pub(super) fn asking_the_queue() {
    ASKED.with(|asked| {
        if let Some(asked) = asked.borrow().as_ref() {
            let stat = std::fs::read_link("/proc/thread-self")
                .ok()
                .map(|link| Path::new("/proc").join(link).join("stat"));
            let _ = asked.send(stat);
        }
    });
}

/// Tell `asked` on each ask of a write of the ledger on this thread, so a test knows that a
/// second writer waits behind the first.
pub(super) fn tell_when_asked(asked: Sender<Option<PathBuf>>) {
    ASKED.with(|told| *told.borrow_mut() = Some(asked));
}

/// The instant of the last begin of a write of the ledger on this thread.
pub(super) fn last_began() -> Option<Instant> {
    BEGAN.with(|began| began.borrow().last().copied())
}

/// A step of the give-back after migration 23, as the hooks of the ledger name it.
pub(super) use super::hooks::GiveBack;

/// The hook right before the ask of a step of the give-back: it runs the first act that the test
/// set for its kind.
pub(super) fn asking(step: GiveBack) {
    let act = BEFORE.with(|before| {
        let mut before = before.borrow_mut();
        let at = before.iter().position(|(kind, _)| *kind == step)?;
        Some(before.remove(at).1)
    });
    if let Some(act) = act {
        act();
    }
}

/// The hook right after a step of the give-back ended well.
pub(super) fn gave(step: GiveBack) {
    GIVEN.with(|given| given.borrow_mut().push((step, Instant::now())));
}

/// Run `act` on this thread right before the next ask of a step of the kind `step`.
pub(super) fn before(step: GiveBack, act: impl FnOnce() + 'static) {
    BEFORE.with(|before| before.borrow_mut().push((step, Box::new(act))));
}

/// The steps of the give-back on this thread, in their order, which this read clears.
pub(super) fn given_back() -> Vec<(GiveBack, Instant)> {
    GIVEN.with(|given| std::mem::take(&mut *given.borrow_mut()))
}

/// The variable that runs a test of [`alone`] in its child process.
const ALONE: &str = "TADORU_TEST_LEDGER_QUEUE_ALONE";

/// Whether this run of the test `name` does its work. A test here holds the write queue of the
/// process for seconds, which every test of this binary shares, so it runs in a child process of
/// its own. In the parent it runs the child, which must pass, and gives `false`.
pub(super) fn alone(name: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    crate::record_times::tests::in_a_child(name, ALONE);
    false
}

const NOW: i64 = 1_000_000;

const WIDE: RecordLimits = RecordLimits {
    caller_journal: NonZeroU64::MAX,
    caller_quiet: NonZeroU64::MAX,
    zone_journal: NonZeroU64::MAX,
    server_journal: NonZeroU64::MAX,
    audit_rows: NonZeroU64::MAX,
    audit_seconds: NonZeroU64::MAX,
    zone_pinned: NonZeroU64::MAX,
    server_pinned: NonZeroU64::MAX,
};

fn id(name: &str) -> CommandId {
    CommandId::new(name).unwrap()
}

fn request() -> RecordRequest<'static> {
    RecordRequest {
        key: RecordKey::new([7; 16]),
        caller: "alice",
        fingerprint: [1; 32],
        precondition: None,
        revision: Revision::new(4),
        zone: "a-test",
        user: "operator",
        by: crate::control::tests::tester(),
        summary: "zone records",
        counts_shared_quotas: true,
        kind: RecordKind::Change,
    }
}

fn place() -> JournalPlace {
    JournalPlace {
        journal: [3; 16],
        sequence: 1,
    }
}

fn body() -> AnswerBody {
    AnswerBody::new(b"{}".to_vec()).unwrap()
}

/// Every row of every table of the ledger at `dir`, each column as SQLite holds it, read by a
/// connection of its own.
fn everything(dir: &Path) -> Vec<String> {
    let connection = Connection::open(dir.join(crate::state_file::STATE_FILE)).unwrap();
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut rows = Vec::new();
    for table in tables {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY 1"))
            .unwrap();
        let columns = statement.column_count();
        let mut read = statement.query([]).unwrap();
        while let Some(row) = read.next().unwrap() {
            let cells: Vec<String> = (0..columns)
                .map(|column| format!("{:?}", row.get_ref(column).unwrap()))
                .collect();
            rows.push(format!("{table}: {}", cells.join(", ")));
        }
    }
    rows
}

/// One write of the ledger, by its name.
type Write = Box<dyn Fn(&ControlStore) -> Result<(), StoreError> + Send + Sync>;

/// Every write of [`ControlStore`], each with arguments that it takes: its body never runs behind
/// a held queue, so no write needs rows to stand first.
fn writes(witness: &crate::SerialWitness) -> Vec<(&'static str, Write)> {
    let now = UnixSeconds::new(NOW);
    let intent = witness
        .intent_of(WitnessCommandKind::Reset, &[], now)
        .unwrap();
    let file = witness.file().unwrap();
    let api = ChangeOrigin::Api {
        user: String::from("alice"),
    };
    let acme = ChangeOrigin::Acme {
        zone: String::from("a.test"),
    };
    let txt = AcmeTxt {
        zone: String::from("a.test"),
        owner: String::from("_acme-challenge.a.test"),
        value: String::from("v"),
    };
    let statement = |name: &'static str| {
        let command = Box::leak(Box::new(id(name)));
        FreezeStating {
            command,
            zone: "a.test",
            journal: Some([3; 16]),
            sequence: 1,
            on: StatedOn::Read,
            stated: Stated::NotFrozen,
            actor: "uid:0",
            by: crate::control::tests::tester(),
            now,
        }
    };
    let bases = || JournalBases::new(Revision::new(4));
    vec![
        (
            "begin_act",
            Box::new(move |store: &ControlStore| {
                let act = crate::NewAct {
                    action: crate::ActAction::CacheFlush,
                    object: Some("all"),
                    detail: None,
                    by: crate::control::tests::tester(),
                    now,
                };
                store.begin_act(&act).map(drop)
            }) as Write,
        ),
        (
            "end_act",
            Box::new(move |store: &ControlStore| {
                store.end_act(crate::control::acts::tests::act_id(1), Ok(None), now)
            }) as Write,
        ),
        (
            "set_values",
            Box::new(move |store: &ControlStore| store.set_values(&id("a"), "{}")) as Write,
        ),
        ("record", {
            let api = api.clone();
            Box::new(move |store: &ControlStore| {
                store
                    .record(
                        &id("c-1"),
                        &api,
                        crate::control::tests::tester(),
                        "a change",
                        now,
                    )
                    .map(drop)
            }) as Write
        }),
        ("record_attempt", {
            let api = api.clone();
            Box::new(move |store: &ControlStore| {
                store
                    .record_attempt(
                        &id("c-2"),
                        &api,
                        crate::control::tests::tester(),
                        "a change",
                        Again::Never,
                        now,
                    )
                    .map(drop)
            })
        }),
        ("record_without_revision", {
            let api = api.clone();
            Box::new(move |store: &ControlStore| {
                store
                    .record_without_revision(
                        &id("c-3"),
                        &api,
                        crate::control::tests::tester(),
                        "a change",
                        &["a.test"],
                        now,
                    )
                    .map(drop)
            })
        }),
        ("record_acme", {
            let (acme, txt) = (acme.clone(), txt.clone());
            Box::new(move |store: &ControlStore| {
                let entry = AcmeEntry {
                    action: AcmeAction::Add,
                    digest: [2; 32],
                };
                store
                    .record_acme(
                        &id("c-4"),
                        &acme,
                        crate::control::tests::tester(),
                        "an add",
                        &entry,
                        &txt,
                        now,
                    )
                    .map(drop)
            })
        }),
        (
            "fail_releasing",
            Box::new(move |store: &ControlStore| store.fail_releasing(&id("c-5"), "no", now)),
        ),
        (
            "fail_unwritten",
            Box::new(move |store: &ControlStore| store.fail_unwritten(&id("c-6"), "no", now)),
        ),
        (
            "stage",
            Box::new(|store: &ControlStore| store.stage(&id("c-7"), b"staged")),
        ),
        (
            "set_changes",
            Box::new(|store: &ControlStore| store.set_changes(&id("c-8"), "changes")),
        ),
        (
            "set_state",
            Box::new(move |store: &ControlStore| {
                store.set_state(&id("c-9"), CommandState::Activated, None, now)
            }),
        ),
        (
            "finish_in_journals",
            Box::new(move |store: &ControlStore| {
                store.finish_in_journals(
                    &id("c-10"),
                    CommandState::Activated,
                    None,
                    now,
                    &[place()],
                )
            }),
        ),
        (
            "record_highest",
            Box::new(|store: &ControlStore| store.record_highest(place())),
        ),
        (
            "record_journal",
            Box::new(|store: &ControlStore| {
                store.record_journal([4; 16], "a.test", 0, [0; 32], Revision::new(1))
            }),
        ),
        (
            "record_replacement",
            Box::new(|store: &ControlStore| {
                store.record_replacement(
                    [5; 16],
                    "a.test",
                    0,
                    [0; 32],
                    Revision::new(1),
                    Replacement::Remake { from: None },
                    FreezeRead::Read,
                )
            }),
        ),
        ("record_journal_command", {
            let api = api.clone();
            Box::new(move |store: &ControlStore| {
                let command = JournalCommand {
                    id: &id("c-11"),
                    origin: &api,
                    by: crate::control::tests::tester(),
                    summary: "a journal command",
                    now,
                };
                store.record_journal_command(
                    &command,
                    [6; 16],
                    "a.test",
                    0,
                    [0; 32],
                    Revision::new(1),
                    Replacement::Remake { from: None },
                    FreezeRead::Read,
                )
            })
        }),
        (
            "record_pruned_base",
            Box::new(|store: &ControlStore| store.record_pruned_base([3; 16], 1, [0; 32])),
        ),
        (
            "record_in_place",
            Box::new(|store: &ControlStore| store.record_in_place([3; 16])),
        ),
        (
            "record_found_journal",
            Box::new(|store: &ControlStore| {
                store
                    .record_found_journal([8; 16], "a.test", 0, [0; 32], false)
                    .map(drop)
            }),
        ),
        ("record_freeze_statement", {
            let statement = statement("c-12");
            Box::new(move |store: &ControlStore| {
                store.record_freeze_statement(&statement).map(drop)
            })
        }),
        ("activate_freeze_statement", {
            let statement = statement("c-13");
            Box::new(move |store: &ControlStore| {
                store.activate_freeze_statement(&statement).map(drop)
            })
        }),
        (
            "ledger_batch",
            Box::new(move |store: &ControlStore| {
                let frame = LedgerFrame {
                    wall: now,
                    at: Instant::now(),
                };
                store.ledger_batch(frame, &Instant::now).map(drop)
            }),
        ),
        (
            "check_record_change_era",
            Box::new(|store: &ControlStore| store.check_record_change_era().map(drop)),
        ),
        (
            "advance_record_change_era",
            Box::new(|store: &ControlStore| store.advance_record_change_era().map(drop)),
        ),
        (
            "admit_record_change",
            Box::new(move |store: &ControlStore| {
                store
                    .admit_record_change(&request(), RecordClass::Quiet, &WIDE, &bases(), now)
                    .map(drop)
            }),
        ),
        (
            "start_record_change",
            Box::new(move |store: &ControlStore| {
                store
                    .start_record_change(&request(), &WIDE, &bases(), now, |_| {
                        RecordStart::NotHeld {
                            problem: String::from("not held"),
                            body: body(),
                        }
                    })
                    .map(drop)
            }),
        ),
        (
            "settle_record_change",
            Box::new(move |store: &ControlStore| {
                store
                    .settle_record_change(&RecordKey::new([7; 16]), &id("c-14"), now, |_| {
                        RecordSettlement::Unknown {
                            problem: String::from("not known"),
                            body: body(),
                        }
                    })
                    .map(drop)
            }),
        ),
        (
            "repair_record_change",
            Box::new(move |store: &ControlStore| {
                store.repair_record_change(&RecordKey::new([7; 16]), &id("c-15"), now)
            }),
        ),
        (
            "prune_record_audit",
            Box::new(move |store: &ControlStore| {
                store.prune_record_audit(now, &WIDE, &bases(), 10).map(drop)
            }),
        ),
        (
            "prune_record_changes",
            Box::new(move |store: &ControlStore| store.prune_record_changes(now, 10).map(drop)),
        ),
        (
            "record_witness_command",
            Box::new(move |store: &ControlStore| {
                store
                    .record_witness_command([9; 16], &intent, "uid:0", &file, now)
                    .map(drop)
            }),
        ),
        (
            "settle_witness_command",
            Box::new(move |store: &ControlStore| {
                store.settle_witness_command([9; 16], AuditState::Unknown, now)
            }),
        ),
        (
            "mark_witness_since",
            Box::new(move |store: &ControlStore| store.mark_witness_since(now).map(drop)),
        ),
    ]
}

/// Hold a place in the write queue of the process on a thread of its own, until the sender that
/// this gives drops or sends.
fn held_queue() -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        WriteQueue::of_the_process()
            .ask()
            .write(&mut other, |_| {
                entered.send(()).unwrap();
                let _ = released.recv_timeout(HANG);
                Ok(())
            })
            .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap();
    (release, holder)
}

/// Run a write of `hold` on a thread of its own, long when `long` says so. This returns once the
/// write holds its place, with the instant of its first statement: the write ends `hold` later.
pub(super) fn held_for(hold: Duration, long: bool) -> Instant {
    let (entered, has_entered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        let body = |_: &rusqlite::Transaction<'_>| {
            entered.send(Instant::now()).unwrap();
            std::thread::sleep(hold);
            Ok(())
        };
        match long {
            true => WriteQueue::of_the_process()
                .ask_long()
                .write(&mut other, body),
            false => WriteQueue::of_the_process().ask().write(&mut other, body),
        }
        .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap()
}

/// The writes of the ledger that take the long slot. Each waits for its deadline in a test of its
/// own, as two of them take the slot one after the other.
const LONG: [&str; 3] = ["ledger_batch", "prune_record_audit", "prune_record_changes"];

/// Each write of the ledger, behind another writer that holds its place in the write queue of the
/// process, fails "in the write queue" at its deadline and writes nothing: each of a table of every
/// write of [`ControlStore`], on a ledger of its own. Once the place is free, each write passes the
/// queue, and the writes that need no row land. Breaks: a write in a transaction of its own outside the queue, as `record_attempt` did
/// with its `BEGIN IMMEDIATE`, or a write of one statement on the connection, as `record_highest`
/// did, and that write passes at once.
mod every_write_of_the_ledger_behind_a_writer_in_the_queue_fails_at_its_deadline {
    use super::LONG;

    #[test]
    fn the_short_ones() {
        let lands = [
            "begin_act",
            "record_attempt",
            "record_highest",
            "record_journal",
        ];
        super::behind_a_held_queue(
            concat!(module_path!(), "::the_short_ones"),
            |name| !LONG.contains(&name),
            34 - LONG.len(),
            &lands,
        );
    }

    macro_rules! long {
        ($($test:ident: $at:literal;)*) => {
            $(
                #[test]
                fn $test() {
                    super::behind_a_held_queue(
                        concat!(module_path!(), "::", stringify!($test)),
                        |name| name == LONG[$at],
                        1,
                        &[],
                    );
                }
            )*
        };
    }

    long! {
        the_batch_of_the_ledger: 0;
        the_prune_of_the_record_audit: 1;
        the_prune_of_the_record_changes: 2;
    }
}

/// The work of the test `test`, a path with the name of the crate, for the `count` writes that
/// `picks` names. With the queue free, each write of `lands` writes.
fn behind_a_held_queue(test: &str, picks: impl Fn(&str) -> bool, count: usize, lands: &[&str]) {
    if !alone(test.split_once("::").unwrap().1) {
        return;
    }
    let witness_dir = tempfile::tempdir().unwrap();
    let witness = crate::state_file::testing::witness(witness_dir.path()).unwrap();
    let table = writes(&witness);
    assert_eq!(table.len(), 34, "the table holds every write of the ledger");
    let cases: Vec<_> = table
        .into_iter()
        .filter(|(name, _)| picks(name))
        .map(|(name, write)| {
            let dir = tempfile::tempdir().unwrap();
            let store = crate::state_file::testing::control(dir.path()).unwrap();
            let before = everything(dir.path());
            (name, write, dir, store, before)
        })
        .collect();
    assert_eq!(cases.len(), count, "the writes of this test");
    let (release, holder) = held_queue();
    // Each write on a thread of its own, so the short ones wait together.
    let waiting: Vec<_> = cases
        .into_iter()
        .map(|(name, write, dir, store, before)| {
            std::thread::spawn(move || {
                let asked = Instant::now();
                let refused = write(&store).unwrap_err().to_string();
                (name, write, dir, store, before, refused, asked.elapsed())
            })
        })
        .collect();
    let mut cases = Vec::new();
    for thread in waiting {
        let (name, write, dir, store, before, refused, waited) = thread.join().unwrap();
        assert!(refused.contains("in the write queue"), "{name}: {refused}");
        assert!(
            waited >= WRITE_WAIT - Duration::from_millis(100),
            "{name}: {waited:?}"
        );
        assert_eq!(everything(dir.path()), before, "{name} wrote nothing");
        cases.push((name, write, dir, store, before));
    }
    release.send(()).unwrap();
    holder.join().unwrap();
    // With the queue free, each write runs its body: the ones that need no row land, and the rest
    // refuse in their body, past the queue.
    for (name, write, _dir, store, _before) in &cases {
        if let Err(error) = write(store) {
            assert!(
                !error.to_string().contains("in the write queue"),
                "{name}: {error}"
            );
        }
    }
    let landed = |name: &str| {
        let (_, _, dir, _, before) = cases.iter().find(|case| case.0 == name).unwrap();
        everything(dir.path()) != *before
    };
    for name in lands {
        assert!(landed(name), "{name} landed");
    }
}

/// The batches of the prunes are long writes: a second one right after the first begins only
/// after the gap of the first, its hold. Two short writes go one after the other. Break: run a
/// batch of a prune as a short write, with `ask()` in place of `ask_long()`, and the second of its
/// pair begins at once.
#[test]
fn a_batch_of_each_prune_takes_the_long_slot() {
    if !alone("control::queue_tests::a_batch_of_each_prune_takes_the_long_slot") {
        return;
    }
    let hold = Duration::from_secs(1);
    let now = UnixSeconds::new(NOW);
    let ways: [(&str, bool, Write); 4] = [
        (
            "ledger_batch",
            true,
            Box::new(move |store: &ControlStore| {
                let frame = LedgerFrame {
                    wall: now,
                    at: Instant::now(),
                };
                store.ledger_batch(frame, &Instant::now).map(drop)
            }),
        ),
        (
            "prune_record_audit",
            true,
            Box::new(move |store: &ControlStore| {
                store
                    .prune_record_audit(now, &WIDE, &JournalBases::new(Revision::new(4)), 10)
                    .map(drop)
            }),
        ),
        (
            "prune_record_changes",
            true,
            Box::new(move |store: &ControlStore| store.prune_record_changes(now, 10).map(drop)),
        ),
        (
            "record_highest",
            false,
            Box::new(|store: &ControlStore| store.record_highest(place())),
        ),
    ];
    for (name, long, write) in ways {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        BEGAN.with(|began| began.borrow_mut().clear());
        HOLD.with(|held| held.set(hold));
        write(&store).unwrap();
        let ended = Instant::now();
        HOLD.with(|held| held.set(Duration::ZERO));
        write(&store).unwrap();
        let began = BEGAN.with(|began| *began.borrow().last().unwrap());
        let gap = began.saturating_duration_since(ended);
        match long {
            true => assert!(gap >= hold / 2, "{name} is long: {gap:?}"),
            false => assert!(gap < hold / 2, "{name} is short: {gap:?}"),
        }
    }
}

/// The close cuts the log in the write queue of the process: behind a writer that holds its place,
/// it fails at the deadline. The connection of the ledger holds no
/// busy timeout, which would clear the handler of a write. Once the place is free, the close cuts
/// the log to nothing. Breaks: a `PRAGMA wal_checkpoint` on the connection, outside the queue,
/// and the close passes at once; a busy timeout left set after the open.
#[test]
fn the_close_cuts_the_log_in_the_queue() {
    if !alone("control::queue_tests::the_close_cuts_the_log_in_the_queue") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    let wait: i64 = store
        .lock_for_tests()
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(wait, 0);
    store.record_highest(place()).unwrap();
    let wal = dir
        .path()
        .join(format!("{}-wal", crate::state_file::STATE_FILE));
    let frames = std::fs::metadata(&wal).unwrap().len();
    assert!(frames > 0);
    let (release, holder) = held_queue();
    let asked = Instant::now();
    let refused = store.close().unwrap_err().to_string();
    assert!(refused.contains("in the write queue"), "{refused}");
    assert!(asked.elapsed() >= WRITE_WAIT - Duration::from_millis(100));
    release.send(()).unwrap();
    holder.join().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    store
        .record_journal([4; 16], "a.test", 0, [0; 32], Revision::new(1))
        .unwrap();
    assert!(std::fs::metadata(&wal).unwrap().len() > 0);
    store.close().unwrap();
    assert_eq!(std::fs::metadata(&wal).map_or(0, |found| found.len()), 0);
}

/// The longest wait of a test of two writers for a step of the other: past it, the test lets the
/// first writer go and fails.
pub(super) const BOUND: Duration = Duration::from_secs(10);

/// The longest hold of the first writer where the second runs behind it, under the deadline of
/// the queue, so a test that fails in this binary does not hold the queue past the deadline of a
/// write of another test.
pub(super) const HOLD_BOUND: Duration = Duration::from_secs(3);

const _: () = assert!(HOLD_BOUND.as_nanos() < WRITE_WAIT.as_nanos());

/// The answer of a hold to the wait for its release: a closed channel is the release.
pub(super) fn let_go(released: &Receiver<()>, bound: Duration) -> Result<(), &'static str> {
    match released.recv_timeout(bound) {
        Err(RecvTimeoutError::Timeout) => Err("the first write let go at the end of its hold"),
        Ok(()) | Err(RecvTimeoutError::Disconnected) => Ok(()),
    }
}

/// When the first of two writers lets its place go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Release {
    /// Once the second sleeps after its hook: the second then runs after the first. The first
    /// holds for [`HOLD_BOUND`] at most.
    OnceTheSecondWaits,
    /// Once the second ends, as at its deadline in the queue. The first holds for [`BOUND`] at
    /// most.
    OnceTheSecondEnds,
}

/// What two writers of [`one_behind_the_other`] gave.
pub(super) struct Pair<A, B> {
    /// The answer of the first writer.
    pub(super) first: A,
    /// The answer of the second writer.
    pub(super) second: B,
    /// When the second began its write, where it did.
    pub(super) began: Option<Instant>,
    /// When the first let its place go, right before its commit.
    pub(super) committing: Instant,
}

impl<A, B> Pair<A, B> {
    /// The answers, once the test holds that the second began after the first let go.
    pub(super) fn in_order(self) -> (A, B) {
        let Some(began) = self.began else {
            panic!("the second write began");
        };
        assert!(
            began >= self.committing,
            "the second write began after the first let go"
        );
        (self.first, self.second)
    }
}

/// Run `first` and then `second`, each on a thread of its own. `first` runs a write of the ledger,
/// and calls the hold that it gets inside the transaction of the write, while it holds its place in
/// the queue. `second` starts once the first holds, and its write takes a place behind it. The
/// first lets go as `release` says. Where the system shows the state of a thread, the wait for the
/// second ends once the thread of the second sleeps after its hook, in the queue or in the busy
/// handler. Each wait is bounded, and every failure lets the first go before a join, so a second
/// write that skips the queue fails the test in a fixed time. A first write that skips it can
/// pass here: the table test of the 31 writes catches each write that skips the queue. A first
/// write that lets go at the end of its hold, not at the release, fails the test after both joins.
pub(super) fn one_behind_the_other<A: Send, B: Send>(
    release: Release,
    first: impl FnOnce(&dyn Fn()) -> A + Send,
    second: impl FnOnce() -> B + Send,
) -> Pair<A, B> {
    let bound = match release {
        Release::OnceTheSecondWaits => HOLD_BOUND,
        Release::OnceTheSecondEnds => BOUND,
    };
    let committing = std::sync::Mutex::new(None);
    let (inside, is_inside) = std::sync::mpsc::channel();
    let (go, released) = std::sync::mpsc::channel::<()>();
    let (asked, has_asked) = std::sync::mpsc::channel();
    let (first, second, began, waited) = std::thread::scope(|scope| {
        let committing = &committing;
        let writer = scope.spawn(move || {
            let hold = || {
                let _ = inside.send(());
                let let_go = let_go(&released, bound);
                *committing.lock().unwrap() = Some((Instant::now(), let_go));
            };
            first(&hold)
        });
        let held = is_inside.recv_timeout(BOUND).is_ok();
        let reader = scope.spawn(move || {
            tell_when_asked(asked);
            let answer = held.then(second);
            (answer, last_began())
        });
        let waited = match held {
            true => waits(&has_asked, bound),
            false => Err("the first write never held its place"),
        };
        let (second, began) = match (release, &waited) {
            (Release::OnceTheSecondEnds, Ok(())) => {
                let ended = reader.join().unwrap();
                drop(go);
                ended
            }
            _ => {
                drop(go);
                reader.join().unwrap()
            }
        };
        (writer.join().unwrap(), second, began, waited)
    });
    if let Err(problem) = waited {
        panic!("{problem}");
    }
    let Some(second) = second else {
        panic!("the second write ran");
    };
    let Some((committing, let_go)) = committing.into_inner().unwrap() else {
        panic!("the first write let go");
    };
    if let Err(problem) = let_go {
        panic!("{problem}");
    }
    Pair {
        first,
        second,
        began,
        committing,
    }
}

/// Wait, within `bound`, for the second writer to reach its hook and then to sleep, in the queue
/// or in the busy handler. Where the system shows no state of a thread, a short pause stands in for
/// the sleep.
pub(super) fn waits(
    has_asked: &Receiver<Option<PathBuf>>,
    bound: Duration,
) -> Result<(), &'static str> {
    let stat = has_asked
        .recv_timeout(bound)
        .map_err(|_| "the second write never took a place in the queue")?;
    let Some(stat) = stat else {
        std::thread::sleep(Duration::from_millis(100));
        return Ok(());
    };
    let until = Instant::now() + bound;
    while Instant::now() < until {
        let Ok(text) = std::fs::read_to_string(&stat) else {
            return Err("the second write ended before the first let go");
        };
        // The state of the thread is the first field after the name in parentheses.
        let state = text
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next());
        if state == Some('S') {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Err("the second write never slept after its hook")
}
