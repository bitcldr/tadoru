//! The readers of a journal that read it through the held open: the scan of the commands that
//! wait, the check of a checkpoint and of a thaw, the trigger of a checkpoint, the gauge of each
//! tick, the plans and the copy of a prune, the finish of `updates.jnl.new`, the move aside of a
//! journal and the marks of a generation. Each one meets a named pipe, a link and a socket at the
//! place of the journal or of the new journal, on a thread with a deadline, and none of them
//! waits; each has a control, with the journal itself in its place.

use super::*;
use zone_store::journal::held::Name;

/// How long a reader may take before the test calls it a hang. Each one takes well under a second
/// where nothing waits.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// What stands at the place of a journal file.
#[derive(Clone, Copy, Debug)]
pub(in crate::command) enum Place {
    Pipe,
    Link,
    Socket,
}

pub(in crate::command) const PLACES: [Place; 3] = [Place::Pipe, Place::Link, Place::Socket];

/// Put `place` at `path`, a file of the directory of a zone under `<root>/state/zones`, in place
/// of what stands there. The link leads to a file `<root>/<name>.target` that holds `bytes`, so
/// no directory that a reader lists holds it. The socket stays bound while the listener that comes
/// back lives.
pub(in crate::command) fn put_at(
    path: &std::path::Path,
    place: Place,
    bytes: &[u8],
) -> Option<std::os::unix::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    match place {
        Place::Pipe => {
            let made = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
            None
        }
        Place::Link => {
            let name = path.file_name().unwrap().to_string_lossy();
            let target = path
                .ancestors()
                .nth(4)
                .unwrap()
                .join(format!("{name}.target"));
            std::fs::write(&target, bytes).unwrap();
            std::os::unix::fs::symlink(&target, path).unwrap();
            None
        }
        Place::Socket => Some(std::os::unix::net::UnixListener::bind(path).unwrap()),
    }
}

/// The words of `place` at `path`, with the way out of the held open.
pub(in crate::command) fn words_at(path: &std::path::Path, place: Place) -> String {
    let why = match place {
        Place::Pipe | Place::Socket => {
            "is not a regular file, such as a named pipe, a socket or a device, so it is not read"
        }
        Place::Link => {
            "is a symbolic link, which is not followed: a journal is a file that this server \
             writes in its place"
        }
    };
    format!(
        "{} {why}. Put the journal file itself in that place. Where what stands there is no \
         journal of this node, move it away",
        path.display()
    )
}

/// `run` on a thread of its own, and its answer, or a failure of the test where it does not answer
/// within [`DEADLINE`]: a reader that waits for the writer of a pipe never answers.
pub(in crate::command) fn within_deadline<T: Send + 'static>(
    what: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(run());
    });
    answer
        .recv_timeout(DEADLINE)
        .unwrap_or_else(|_| panic!("{what} answers, rather than wait for ever"))
}

/// A zone of three updates, `u0` to `u2`, with its manager, and the octets of its journal.
fn three_updates() -> (tempfile::TempDir, ConfigManager, Arc<Live>, Vec<u8>) {
    let (dir, manager, live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200 + i64::try_from(n).unwrap());
    }
    let bytes = std::fs::read(journal(&dir)).unwrap();
    (dir, manager, live, bytes)
}

/// The scan of the commands that wait leaves a zone unread where a pipe, a link or a socket stands
/// at its journal, finds no place of the command in it, and does not wait on the pipe. The
/// control: the journal back in its place, the scan finds the place of `u0`.
/// Break run: the scan opens the journal by its path, and the pipe waits past the deadline.
#[test]
fn the_scan_of_the_commands_that_wait_leaves_a_place_unread() {
    let (dir, manager, _live, bytes) = three_updates();
    drop(manager);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let scan = move |zones: std::path::PathBuf| {
        move || {
            journaled_commands(
                &zones,
                &wanted(&["u0"]),
                &|_, _, _| None,
                &Default::default(),
            )
        }
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        let found = within_deadline("the scan", scan(zones.clone()));
        assert!(
            found.places_in(&command_digest(&id("u0")), &[]).is_empty(),
            "{place:?}"
        );
        assert_eq!(
            found.unread.iter().collect::<Vec<_>>(),
            ["example-test"],
            "{place:?}"
        );
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let found = within_deadline("the scan", scan(zones));
    assert_eq!(found.places_in(&command_digest(&id("u0")), &[]).len(), 1);
    assert!(found.complete_for(&[]));
}

/// A start after a crash that left a command at `received` scans the journals for it. A pipe, a
/// link or a socket at the journal leaves the command waiting, undecided, and the start stops the
/// zone in the words of the place; neither waits on the pipe. The control: the journal back in
/// its place, the start finds the command in no journal and decides it.
/// Break run: the scan of the start by its path, and the pipe waits past the deadline.
#[test]
fn a_start_with_a_command_that_waits_does_not_wait_at_its_scan() {
    let (dir, manager, _live, bytes) = three_updates();
    manager
        .control
        .record_without_revision(
            &id("w1"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(100),
        )
        .unwrap();
    drop(manager);
    let dir = Arc::new(dir);
    let start = |dir: &Arc<tempfile::TempDir>| {
        let at = Arc::clone(dir);
        within_deadline("the start", move || {
            let (_manager, _live, replayed, recovered) = restarted_recovered(&at);
            (replayed.stopped, recovered.waiting)
        })
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        let (stopped, waiting) = start(&dir);
        assert_eq!(waiting, [id("w1")], "{place:?}: the command waits");
        assert_eq!(
            stopped,
            [(example_test(), words_at(&journal(&dir), place))],
            "{place:?}"
        );
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (stopped, waiting) = start(&dir);
    assert!(waiting.is_empty(), "{waiting:?}");
    assert!(stopped.is_empty(), "{stopped:?}");
}

/// A checkpoint by hand refuses a zone whose journal stands at a pipe, a link or a socket, in the
/// words of the place and its way out, and does not wait on the pipe; so does the check of a thaw,
/// which reads the journal the same way. The control: the journal back in its place, the
/// checkpoint is made.
/// Break run: `journal_whole` reads the journal by its path, and the pipe waits past the deadline.
#[test]
fn a_checkpoint_refuses_a_journal_place_that_is_not_read() {
    let (dir, manager, _live, bytes) = three_updates();
    let mut manager = Some(manager);
    let checkpoint = |manager: ConfigManager| {
        within_deadline("the checkpoint", move || {
            let made = manager
                .zones()
                .checkpoint(
                    &example_test(),
                    (
                        crate::command::tests::by_hand(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(300),
                )
                .map(|_| ())
                .map_err(|error| error.to_string());
            (manager, made)
        })
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        let (back, made) = checkpoint(manager.take().unwrap());
        manager = Some(back);
        let refused = made.expect_err("a place that is not read");
        assert!(
            refused.contains(&format!(
                "zone example-test takes no checkpoint: its journal is not read: {}",
                words_at(&journal(&dir), place)
            )),
            "{place:?}: {refused}"
        );
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (_manager, made) = checkpoint(manager.take().unwrap());
    made.expect("the journal in its place takes a checkpoint");
}

/// The trigger of a checkpoint notes a zone whose journal stands at a pipe, a link or a socket as
/// due, as for a journal that does not read, so the tick reads it again under the lock; with no
/// record of the revision, the place is no missing journal either. Neither waits on the pipe. The
/// controls: the journal back in its place, which the record of the revision marks, is below the
/// limits, and a journal that is gone is absent, with no record.
/// Break runs: `journal_past`, then `journal_absent`, by the path, and the pipe waits past the
/// deadline.
#[test]
fn the_trigger_of_a_checkpoint_takes_a_place_as_a_journal_that_does_not_read() {
    let (dir, manager, _live, bytes) = three_updates();
    generation(&manager, "note", note(), 250);
    let revision = manager.generations.current().unwrap().unwrap();
    let mut manager = Some(manager);
    // The trigger under `revision`, which has a record, and under a revision with none, for a zone
    // with an update policy, so a journal below the limits is not quiet either.
    let mut noted = |revision: u64| {
        let taken: ConfigManager = manager.take().unwrap();
        let (back, is_due) = within_deadline("the trigger", move || {
            taken.note_due_at_start(revision, &[(example_test(), true)]);
            let noted = due(&taken);
            taken.checkpoints.lock().unwrap().due.clear();
            (taken, noted)
        });
        manager = Some(back);
        is_due
    };
    assert!(
        !noted(revision.value()),
        "three updates are below the limits"
    );
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        assert!(noted(revision.value()), "{place:?}: due, under a record");
        assert!(
            noted(revision.value() + 1_000),
            "{place:?}: due, with no record"
        );
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    assert!(
        !noted(revision.value() + 1_000),
        "a journal that is gone is absent"
    );
    std::fs::write(journal(&dir), &bytes).unwrap();
    assert!(!noted(revision.value()), "the journal back in its place");
}

/// The gauge of the journals counts a zone whose journal stands at a pipe, a link or a socket as
/// unknown, does not wait on the pipe, and goes on to the next zone, which it counts. The control:
/// the journal back in its place counts its three transactions.
/// Break run: the gauge opens the journal by its path, and the pipe waits past the deadline.
#[test]
fn the_gauge_skips_a_place_that_is_not_read_and_counts_the_next_zone() {
    use crate::command::JournalCount::{Count, Unknown};
    let (dir, manager, _live, bytes) = three_updates();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(other_command("o1", 9), UnixSeconds::new(210))
        .unwrap();
    let other = zone::ZoneId::new("other-test").unwrap();
    let mut manager = Some(manager);
    let mut counts = || {
        let taken: ConfigManager = manager.take().unwrap();
        let (back, counts) = within_deadline("the gauge", move || {
            let counts = taken.zones().journal_transactions();
            (taken, counts)
        });
        manager = Some(back);
        counts
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        let counted = counts();
        assert_eq!(counted.get(&example_test()), Some(&Unknown), "{place:?}");
        assert_eq!(counted.get(&other), Some(&Count(1)), "{place:?}");
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    let counted = counts();
    assert_eq!(counted.get(&example_test()), Some(&Count(3)));
    assert_eq!(counted.get(&other), Some(&Count(1)));
}

/// The plans of a prune read the header of each journal held: a pipe, a link or a socket at the
/// journal leaves the zone unread, so no prune runs, and none waits on the pipe. The control: the
/// journal back in its place, the prune runs.
/// Break run: `read_header` opens the journal by its path, and the pipe waits past the deadline.
#[test]
fn the_plans_of_a_prune_leave_a_place_that_is_not_read_alone() {
    let (dir, manager, _live, _) = due_for_a_prune();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut manager = Some(manager);
    let mut pruned = || {
        let taken: ConfigManager = manager.take().unwrap();
        let (back, ran) = within_deadline("the prune", move || {
            let ran = prune_now(&taken);
            (taken, ran)
        });
        manager = Some(back);
        ran
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        assert_eq!(pruned(), None, "{place:?}");
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    assert!(matches!(
        pruned(),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
}

/// The copy of a prune reads the journal held at each catch-up and at the check after its
/// rename: a pipe, a link or a socket swapped in at the journal during the copy fails the prune
/// in the words of the place, and one swapped in after the rename stops the zone, and neither
/// waits on the pipe. The control is the prune of the test before, which runs.
/// Break runs: the catch-up (`delta_within`), then `check_renamed`, by the path, and the pipe
/// waits past the deadline.
#[cfg(debug_assertions)]
#[test]
fn the_copy_of_a_prune_refuses_a_place_swapped_in_and_does_not_wait() {
    for place in PLACES {
        let (dir, manager, _live, _) = due_for_a_prune();
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let (at, keep) = (path.clone(), bytes.clone());
        let failed = within_deadline("the copy", move || {
            let socket = std::rc::Rc::new(std::cell::RefCell::new(None));
            let held = std::rc::Rc::clone(&socket);
            zone_store::journal::rewrite::DURING_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    *held.borrow_mut() = put_at(&at, place, &keep);
                }));
            });
            crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
            let ran = manager
                .zones()
                .run_one_due_prune(std::time::Instant::now(), false);
            crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
            drop(socket);
            ran.map(|(_, outcome)| outcome.map(|_| ()).map_err(|error| error.to_string()))
        });
        let refused = failed.expect("a prune ran").expect_err("the copy fails");
        assert!(
            refused.contains(&words_at(&path, place)),
            "{place:?}: {refused}"
        );

        let (dir, manager, live, _) = due_for_a_prune();
        let path = journal(&dir);
        let (at, keep) = (path.clone(), bytes);
        let stopped = within_deadline("the check after the rename", move || {
            let socket = std::rc::Rc::new(std::cell::RefCell::new(None));
            let held = std::rc::Rc::clone(&socket);
            zone_store::journal::rewrite::AFTER_RENAME.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |_: &std::path::Path| {
                    *held.borrow_mut() = put_at(&at, place, &keep);
                }));
            });
            let ran = prune_now(&manager);
            drop(socket);
            (ran, manager.head(&example_test()))
        });
        assert!(
            matches!(
                stopped.0,
                Some(crate::command::Pruned::Done { base: 5, .. })
            ),
            "{place:?}"
        );
        assert!(
            matches!(stopped.1, Some(Head::Unsettled { .. })),
            "{place:?}: the zone stops"
        );
        drop(live);
    }
}

/// The check of the copy of a prune opens the copy held, before the lock of the applier and under
/// it: a pipe, a link or a socket swapped in at `updates.jnl.prune` fails the prune in the words
/// of the place, keeps the journal, and does not wait on the pipe, so no update waits behind the
/// lock. The control is the prune of the plans above, which runs.
/// Break run: `Copy::check` opens the copy by its path, and the pipe waits past the deadline.
#[cfg(debug_assertions)]
#[test]
fn the_check_of_the_copy_of_a_prune_refuses_a_place_swapped_in() {
    for (at, place) in [0, 1]
        .into_iter()
        .flat_map(|at| PLACES.map(|place| (at, place)))
    {
        let (dir, manager, _live, _) = due_for_a_prune();
        let copy = journal(&dir).with_file_name(zone_store::journal::rewrite::PRUNED);
        let shown = copy.clone();
        let (failed, frames) = within_deadline("the check of the copy", move || {
            let socket = std::rc::Rc::new(std::cell::RefCell::new(None));
            let held = std::rc::Rc::clone(&socket);
            // The check under the lock comes after an update that lands during the copy.
            crate::command::prune::journal_prune::AFTER_COPY.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|manager: &ConfigManager| {
                    manager
                        .zones()
                        .submit_update(command("u7", add("g", 7)), UnixSeconds::new(450))
                        .unwrap();
                }));
            });
            zone_store::journal::rewrite::BEFORE_CHECK.with(|hook| {
                *hook.borrow_mut() = Some((
                    at,
                    Box::new(move |path: &std::path::Path| {
                        *held.borrow_mut() = put_at(path, place, b"a copy");
                    }),
                ));
            });
            crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
            let ran = manager
                .zones()
                .run_one_due_prune(std::time::Instant::now(), false);
            crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
            drop(socket);
            let failed = ran.map(|(_, outcome)| outcome.map(|_| ()).map_err(|e| e.to_string()));
            (failed, journal_frames(&dir))
        });
        let refused = failed.expect("a prune ran").expect_err("the check fails");
        assert!(
            refused.contains(&words_at(&shown, place)),
            "{at} {place:?}: {refused}"
        );
        assert_eq!(
            frames,
            (0, (1..=7).collect()),
            "{at} {place:?}: the journal kept"
        );
    }
}

/// The count of the octets of a prune reads the journal held: a pipe, a link or a socket at the
/// journal counts none, and does not wait on the pipe. The control: the journal itself counts the
/// octets of its frames.
/// Break run: `octets_through` opens the journal by its path, and the pipe waits past the
/// deadline.
#[test]
fn the_count_of_a_prune_counts_none_of_a_place_that_is_not_read() {
    let (dir, manager, _live, _) = due_for_a_prune();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut manager = Some(manager);
    let mut counted = || {
        let taken: ConfigManager = manager.take().unwrap();
        let (back, octets) = within_deadline("the count", move || {
            let octets = taken.octets_through(&example_test(), 0, 5);
            (taken, octets)
        });
        manager = Some(back);
        octets
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        assert_eq!(counted(), 0, "{place:?}");
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    assert!(counted() > 0, "the control counts the frames");
}

/// The finish of a new journal reads the header of `updates.jnl.new` held: a pipe, a link or a
/// socket there fails the update in the words of the place, and does not wait on the pipe; the
/// zone shows at its files with the reason, and a checkpoint refuses it. The control: with nothing
/// at the place, the update goes in.
/// Break run: `finish_journal` opens `updates.jnl.new` by its path, and the pipe waits past the
/// deadline.
#[test]
fn the_finish_of_a_new_journal_refuses_a_place_that_is_not_read() {
    let (dir, manager, live, bytes) = three_updates();
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    let mut manager = Some(manager);
    let at = Arc::clone(&live);
    let mut update = |n: usize| {
        let taken: ConfigManager = manager.take().unwrap();
        let live = Arc::clone(&at);
        let (back, done, state, checkpoint) = within_deadline("the update", move || {
            let done = taken
                .zones()
                .submit_update(
                    command(&format!("n{n}"), add(&format!("n{n}"), 1)),
                    UnixSeconds::new(300),
                )
                .map(|_| ())
                .map_err(|error| format!("{error:?}"));
            let state = taken
                .zones()
                .zone_states(&live.snapshot())
                .into_iter()
                .find(|(zone, _, _)| *zone == example_test())
                .map(|(_, state, why)| (state, why.to_string()));
            let checkpoint = match done {
                Ok(()) => Ok(()),
                Err(_) => taken
                    .zones()
                    .checkpoint(
                        &example_test(),
                        (
                            crate::command::tests::by_hand(),
                            tadoru_core::rights::Authority::Socket,
                            tadoru_core::Acting::server(),
                        ),
                        UnixSeconds::new(310),
                    )
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
            };
            (taken, done, state, checkpoint)
        });
        manager = Some(back);
        (done, state, checkpoint)
    };
    for (n, place) in PLACES.into_iter().enumerate() {
        let _socket = put_at(&new, place, &bytes);
        let (done, state, checkpoint) = update(n);
        let words = format!(
            "a new journal of zone example-test cannot be read: {}",
            words_at(&new, place)
        );
        let failed = done.expect_err("a place that is not read");
        assert!(failed.contains(&words), "{place:?}: {failed}");
        let (state, why) = state.expect("a state of the zone");
        assert_eq!(state, ZoneState::AtFiles, "{place:?}");
        assert!(
            why.contains(&format!(
                "a journal that an earlier writer left cannot be finished: {words}"
            )),
            "{place:?}: {why}"
        );
        checkpoint.expect_err("a checkpoint refuses the zone");
    }
    std::fs::remove_file(&new).unwrap();
    update(9)
        .0
        .expect("nothing at the place of the new journal");
    assert!(serves(&live, "n9"));
}

/// The move aside of a journal syncs it held: a pipe, a link or a socket at the place is refused
/// in its words, moves nothing, and does not wait on the pipe. The control: the journal itself
/// moves to `updates.jnl.torn`.
/// Break run: `move_aside` opens the file by its path to sync it, and the pipe waits past the
/// deadline.
#[test]
fn the_move_aside_of_a_journal_refuses_a_place_that_is_not_read() {
    let (dir, manager, _live, bytes) = three_updates();
    drop(manager);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let aside = journal(&dir).with_file_name(format!("{FILE}.torn"));
    let moved = |zones: std::path::PathBuf| {
        within_deadline("the move aside", move || {
            move_aside(&zones, &example_test(), Name::Journal, "torn").map_err(|e| e.to_string())
        })
    };
    for place in PLACES {
        let _socket = put_at(&journal(&dir), place, &bytes);
        let refused = moved(zones.clone()).expect_err("a place that is not read");
        assert_eq!(refused, words_at(&journal(&dir), place), "{place:?}");
        assert!(!aside.exists(), "{place:?}: nothing moved");
    }
    std::fs::remove_file(journal(&dir)).unwrap();
    std::fs::write(journal(&dir), &bytes).unwrap();
    moved(zones).expect("the journal moves aside");
    assert_eq!(std::fs::read(&aside).unwrap(), bytes);
    assert!(!journal(&dir).exists());
}

/// The marks of a new generation read each journal held: a pipe, a link or a socket at the
/// journal is a journal that does not read, so the generation goes in and does not mark a head that
/// it did not read, and does not wait on the pipe. A zone that no generation marked yet keeps its
/// anchor as base and head, from the chain; a zone that the generation before marked keeps those
/// marks, from the read of the marks. The controls: with the journal itself in its place, the
/// generation marks it at its head.
/// Breaks run: the chain reading of the marks, then the read of the marks, by the path, and the
/// pipe waits past the deadline.
#[test]
fn the_marks_of_a_generation_read_a_place_as_a_journal_that_does_not_read() {
    // The marks of `example-test` that a generation records over `place`, after three updates, and
    // where `marked` says so, after a generation that marks them and a fourth update.
    let marked = |place: Option<Place>, marked: bool| {
        let (dir, manager, _live, _) = three_updates();
        if marked {
            generation(&manager, "first", note(), 250);
            update_n(&manager, 3, 260);
        }
        let path = journal(&dir);
        let bytes = std::fs::read(&path).unwrap();
        let payload = match marked {
            true => crate::command::tests::replace("notes/a.md", "a note\n"),
            false => note(),
        };
        within_deadline("the generation", move || {
            let _socket = place.and_then(|place| put_at(&path, place, &bytes));
            generation(&manager, "note", payload, 300);
            let revision = manager.generations.current().unwrap().unwrap();
            let record = manager.recorded_generation(revision).unwrap().unwrap();
            let head = record
                .journals
                .iter()
                .find(|marks| marks.zone == "example-test")
                .map(|marks| marks.head.sequence);
            let listed = record.unmarked.iter().any(|zone| zone == "example-test");
            drop(dir);
            (head, listed)
        })
    };
    for place in PLACES {
        assert_eq!(
            marked(Some(place), false),
            (Some(0), false),
            "{place:?}: the anchor"
        );
        assert_eq!(
            marked(Some(place), true),
            (Some(3), false),
            "{place:?}: the marks before"
        );
    }
    assert_eq!(
        marked(None, false),
        (Some(3), false),
        "the head of the journal"
    );
    assert_eq!(
        marked(None, true),
        (Some(4), false),
        "the head of the journal"
    );
}
