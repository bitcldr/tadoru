//! A save of a signed zone where a step fails: what stands then, who is taken, and what the next try
//! or the next start makes of it.

use super::*;
use crate::command::applying::owner::State;
use crate::command::signing::renew::hooks::BEFORE_SETTLE;

/// Make each proof of a row fail in the store of `disk`, as a disk that takes no write: each one, or
/// only those after the decision `after` ended.
pub(super) fn stop_proofs(disk: &Disk, after: Option<&str>) {
    let when = after.map_or_else(String::new, |command| {
        format!(
            "WHEN (SELECT ended_at FROM signing_decisions WHERE command = '{command}') IS NOT NULL"
        )
    });
    disk.outside(&format!(
        "CREATE TRIGGER no_proof BEFORE UPDATE ON witness {when}
         BEGIN SELECT RAISE(ABORT, 'the disk takes no write, for a test'); END"
    ));
}

pub(super) fn let_proofs(disk: &Disk) {
    disk.outside("DROP TRIGGER no_proof");
}

pub(super) fn held(server: &Server) -> Vec<State> {
    let applying = server
        .manager
        .hold_for(crate::command::applying::Purpose::Ledger);
    let applying = applying.unwrap();
    let held = applying.locked().owner().held();
    held.into_iter().map(|(_, state)| state).collect()
}

/// While the change `edit` has no end, no other writer is taken, and none leaves a trace.
fn bars(server: &Server, case: &str) {
    assert!(server.update("barred", 6).is_err(), "{case}");
    let id = CommandId::new("barred").unwrap();
    assert!(server.manager.control.get(&id).unwrap().is_none(), "{case}");
    let refused = server
        .save("other", replace(META, &signed_for(20)))
        .unwrap_err();
    assert!(
        matches!(refused, CommandError::NotSettled { .. }),
        "{case}: {refused:?}"
    );
    let other = CommandId::new("other").unwrap();
    assert!(
        server.manager.control.get(&other).unwrap().is_none(),
        "{case}"
    );
    // The change itself says that it is not at its end.
    let again = server.edit("edit", 2, 9).unwrap_err();
    assert!(
        matches!(
            again,
            CommandError::Unfinished { .. } | CommandError::NotSettled { .. }
        ),
        "{case}: {again:?}"
    );
}

/// The write of a decision fails, and the store says at once whether it is there: with a decision
/// the change goes on, and with none everything of it goes.
/// Breaks: a failed write counts as one that wrote nothing. The row is final before the files went.
#[test]
fn a_write_of_the_decision_that_failed_is_asked_once_more() {
    for landed in [true, false] {
        let (disk, serial) = Disk::signed();
        let server = disk.start(T0);
        server.store(|store| match landed {
            true => store.fail_next_write_after_commit(),
            false => store.fail_next_write(),
        });
        let saved = server.edit("edit", 2, 9);
        let row = server.row("edit");
        assert_eq!(saved.is_ok(), landed, "{saved:?}");
        assert_eq!(disk.has(row.revision.unwrap()), landed);
        assert_eq!(disk.files(), (true, false), "{landed}");
        assert!(!disk.is_open(), "{landed}");
        assert!(held(&server).is_empty(), "{landed}");
        match landed {
            true => {
                assert_eq!(row.state, CommandState::Activated);
                assert!(server.serves().unwrap() > serial);
            }
            false => {
                assert_eq!(row.state, CommandState::Failed);
                assert_eq!(server.serves(), Ok(serial));
            }
        }
        server.update("u1", 7).unwrap();
    }
}

/// The write of a decision has no known end, because the proof fails too. No other writer is taken
/// then. The next writer that comes after the fault finds out, with no restart, and is taken itself.
/// Breaks: the retry goes to the walk at once. The files of a change that can be decided go.
#[test]
fn a_decision_with_no_known_end_is_asked_again() {
    for landed in [true, false] {
        for by in ["writer", "pass", "restart"] {
            let case = format!("{landed}, {by}");
            let (disk, serial) = Disk::signed();
            let mut server = disk.start(T0);
            stop_proofs(&disk, None);
            server.store(|store| match landed {
                true => store.fail_next_write_after_commit(),
                false => store.fail_next_write(),
            });
            let refused = server.edit("edit", 2, 9).unwrap_err();
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{case}: {refused:?}"
            );
            assert_eq!(held(&server), [State::Deciding], "{case}");
            assert_eq!(server.serves(), Ok(serial), "{case}");
            assert_eq!(disk.files(), (true, true), "{case}");
            bars(&server, &case);
            let_proofs(&disk);
            match by {
                "writer" => server.update("u1", 7).unwrap(),
                "pass" => server.manager.settle_signing(at(40)),
                _ => {
                    drop(server);
                    server = disk.start(T0);
                }
            }
            assert!(held(&server).is_empty(), "{case}");
            assert!(!disk.is_open(), "{case}");
            assert_eq!(disk.files(), (true, false), "{case}");
            let row = server.row("edit");
            assert_eq!(disk.has(row.revision.unwrap()), landed, "{case}");
            match landed {
                true => {
                    assert_eq!(row.state, CommandState::Activated, "{case}");
                    assert_eq!(server.serves(), Ok(disk.row(APEX).serial.value()), "{case}");
                    assert!(server.serves().unwrap() > serial, "{case}");
                    assert_eq!(server.live.revision(), row.revision.unwrap(), "{case}");
                }
                false => {
                    assert_eq!(row.state, CommandState::Failed, "{case}");
                    assert_eq!(server.serves(), Ok(serial), "{case}");
                }
            }
            server.update("u2", 5).unwrap();
        }
    }
}

/// A walk that stops before its pointer, after it, or after its last row keeps the change with its
/// owner. The clients have what they had, and the next writer takes the change to its end.
/// Breaks: a row moves on a pointer that is not durable. The bar goes with the last row. The set of
/// the change is published before its end is proven.
#[test]
fn a_walk_that_stops_goes_on_with_the_next_writer() {
    for step in ["before", "after", "ended"] {
        for by in ["writer", "pass", "restart"] {
            let case = format!("{step}, {by}");
            let (disk, serial) = Disk::signed();
            let mut server = disk.start(T0);
            let before = server.live.revision();
            match step {
                "before" => stop_proofs(&disk, None),
                "after" => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| fail_pointer_sync_for_tests(true)));
                }),
                _ => stop_proofs(&disk, Some("edit")),
            }
            let refused = server.edit("edit", 2, 9).unwrap_err();
            BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
            assert!(
                matches!(refused, CommandError::NotSettled { .. }),
                "{case}: {refused:?}"
            );
            let state = held(&server);
            assert!(
                matches!(state[..], [State::Walking | State::Publishing]),
                "{case}: {state:?}"
            );
            assert_eq!(server.serves(), Ok(serial), "{case}");
            assert_eq!(server.live.revision(), before, "{case}");
            assert_eq!(
                disk.row(APEX).serial.value() > serial,
                step == "ended",
                "{case}"
            );
            assert_eq!(server.state("edit"), CommandState::Staged, "{case}");
            bars(&server, &case);
            match step {
                "after" => fail_pointer_sync_for_tests(false),
                _ => let_proofs(&disk),
            }
            match by {
                "writer" => server.update("u1", 7).unwrap(),
                "pass" => server.manager.settle_signing(at(40)),
                _ => {
                    drop(server);
                    server = disk.start(T0);
                }
            }
            assert!(held(&server).is_empty(), "{case}");
            assert_eq!(server.serves(), Ok(disk.row(APEX).serial.value()), "{case}");
            assert!(server.serves().unwrap() > serial, "{case}");
            assert_eq!(server.state("edit"), CommandState::Activated, "{case}");
            assert_eq!(disk.files(), (true, false), "{case}");
            assert!(!disk.is_open(), "{case}");
            let text = std::fs::read_to_string(disk.dir.path().join("config").join(RECORDS));
            assert_eq!(text.unwrap(), records_at(APEX, 2, 9), "{case}");
            server.update("u2", 5).unwrap();
        }
    }
}

/// A pointer that does not sync before the decision drops the change. A discard that fails keeps the
/// row of a dropped change from its end until the directory went, and it holds no writer of records.
/// Break: the row says `failed` first, and then nobody looks for the directory again.
#[test]
fn a_dropped_change_goes_whole_before_its_row() {
    for by in ["pass", "restart"] {
        let (disk, serial) = Disk::signed();
        let mut server = disk.start(T0);
        disk.outside(
            "CREATE TRIGGER no_stage BEFORE UPDATE ON commands WHEN NEW.state = 'staged'
             BEGIN SELECT RAISE(ABORT, 'no staged row, for a test'); END",
        );
        FAIL_DISCARD.with(|fail| fail.set(true));
        let refused = server.edit("edit", 2, 9).unwrap_err();
        disk.outside("DROP TRIGGER no_stage");
        FAIL_DISCARD.with(|fail| fail.set(false));
        assert!(
            !matches!(refused, CommandError::NotSettled { .. }),
            "{refused:?}"
        );
        let row = server.row("edit");
        let revision = row.revision.unwrap();
        assert_ne!(row.state, CommandState::Failed);
        assert!(disk.has(revision));
        assert_eq!(held(&server), [State::Dropping]);
        assert_eq!(server.serves(), Ok(serial));
        match by {
            "pass" => server.manager.settle_signing(at(40)),
            _ => {
                drop(server);
                server = disk.start(T0);
            }
        }
        assert_eq!(server.state("edit"), CommandState::Failed, "{by}");
        assert!(!disk.has(revision), "{by}");
        assert_eq!(disk.files(), (true, false), "{by}");
        assert_eq!(server.serves(), Ok(serial), "{by}");
        server.edit("again", 2, 9).unwrap();
    }
}

/// A stop of the server at the pointer and at the name of the file: the next start ends the change,
/// and the zone serves its new version. So does the first version of a zone, in a directory that the
/// change made.
/// Break: the start drops a decided change.
#[test]
fn a_crash_after_the_decision_ends_at_the_next_start() {
    for first in [true, false] {
        for step in ["pointer", "name"] {
            let case = format!("{first}, {step}");
            let disk = match first {
                true => Disk::new(),
                false => Disk::signed().0,
            };
            let serial = disk.row(APEX).serial.value();
            let server = disk.start(T0);
            match step {
                "pointer" => BEFORE_POINTER.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|_| panic!("the crash of the test")));
                }),
                _ => BEFORE_SETTLE.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(|| panic!("the crash of the test")));
                }),
            }
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match first {
                true => server.save("edit", replace(META, &signed_for(14))),
                false => server.edit("edit", 2, 9),
            }));
            BEFORE_POINTER.with(|hook| {
                if let Ok(mut hook) = hook.try_borrow_mut() {
                    hook.take();
                }
            });
            assert!(crashed.is_err(), "{case}");
            drop(server);
            let server = disk.start(T0);
            assert_eq!(server.serves(), Ok(serial + 1), "{case}");
            assert_eq!(server.state("edit"), CommandState::Activated, "{case}");
            assert_eq!(disk.files(), (true, false), "{case}");
            assert!(!disk.is_open(), "{case}");
        }
    }
}

/// A version that cannot take its name serves, because its row names it, and the name follows.
/// Break: the zone waits for the name.
#[test]
fn a_version_of_a_save_serves_while_its_name_waits() {
    let (disk, serial) = Disk::signed();
    let server = disk.start(T0);
    let path = disk.path(Which::Committed);
    let taken = path.clone();
    BEFORE_SETTLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&taken).unwrap();
            std::fs::create_dir(&taken).unwrap();
            None
        }));
    });
    server.edit("edit", 2, 9).unwrap();
    assert!(server.serves().unwrap() > serial);
    assert_eq!(server.state("edit"), CommandState::Activated);
    assert_eq!(disk.files(), (true, true));
    std::fs::remove_dir(&path).unwrap();
    assert!(server.manager.zones().settle_signed_versions().is_empty());
    assert_eq!(disk.files(), (true, false));
    drop(server);
    assert!(disk.start(T0).serves().unwrap() > serial);
}

/// Make the next read of the store of `manager` fail once the ledger has the result of a change of
/// signed zones. The next thing that the store does then is to forget the decision.
struct FailsAtTheResult(Arc<ConfigManager>);

/// The text of one event.
#[derive(Default)]
struct Said(String);

impl tracing::field::Visit for Said {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FailsAtTheResult {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut said = Said::default();
        event.record(&mut said);
        if said.0 == "the ledger has the end of a change of signed zones" {
            let held = self.0.witness_lock();
            let armed = held.as_ref().unwrap().on_signing(None, |store, _| {
                store.fail_next_read();
                Ok(())
            });
            armed.unwrap();
        }
    }
}

/// The last write of a change of signed zones, which forgets its decision, stands, and the read after
/// it fails. The first try of the open work fails to read too, and says so. The next one reads the
/// rows and finds the decision gone, so nothing is open, and the zone gets new signatures when it is
/// due.
/// Breaks: rows that did not read are no open work. A try does not read them. A decision that is gone
/// keeps its owner.
#[test]
fn a_read_that_fails_after_the_last_write_ends_no_renewal() {
    use tracing_subscriber::layer::SubscriberExt as _;
    // With a second dispatcher alive, a callsite that another thread met first is wanted here too.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let (disk, first) = Disk::signed();
    let server = disk.start(T0);
    let fails = FailsAtTheResult(Arc::clone(&server.manager));
    let log = tracing_subscriber::registry().with(fails);
    tracing::subscriber::with_default(log, || server.edit("edit", 2, 9)).unwrap();
    let serial = server.serves().unwrap();
    assert!(serial > first);
    assert!(!disk.is_open(), "the store forgot the decision");
    let is_behind = || {
        let held = server.manager.witness_lock();
        held.as_ref().unwrap().is_behind()
    };
    assert!(is_behind());
    assert_eq!(held(&server), [State::Result]);

    let signing = || server.manager.zones().signing();
    let due = |wall| {
        let now = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(wall);
        let mut seen = crate::command::SeenVersions::default();
        signing().renewals(&mut seen, now).pop().unwrap().due
    };
    let late = T0 + 13 * DAY;
    assert_eq!(due(late), crate::command::RenewalDue::Never);
    server.store(state::SerialWitness::fail_next_read);
    signing().settle_open(at(40));
    assert!(is_behind());
    assert!(signing().is_open());
    signing().settle_open(at(60));
    assert!(!is_behind());
    assert!(!signing().is_open());
    assert_eq!(held(&server), []);
    let now = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(late);
    let is_due = matches!(due(late), crate::command::RenewalDue::At(at) if at <= now);
    assert!(is_due);
    server.hands.wall.store(late, Ordering::SeqCst);
    let renewed = server.renew(late);
    assert!(
        matches!(renewed, crate::command::Renewed::Moved { .. }),
        "{renewed:?}"
    );
}
