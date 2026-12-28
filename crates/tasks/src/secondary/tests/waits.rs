//! A zone turned on again, a zone that leaves and comes back while it is off, the generation that
//! the lock compares, and the bounded waits of the reads of the book.

use super::*;

/// Whether the directory of `apex` holds a temporary file of a copy.
fn staged(running: &Running, apex: &str) -> bool {
    let directory = running.copy_file(apex).parent().unwrap().to_path_buf();
    std::fs::read_dir(&directory).is_ok_and(|mut names| {
        names
            .any(|name| name.is_ok_and(|name| name.file_name().to_string_lossy().ends_with(".tmp")))
    })
}

/// The generation of `copy.test` in the applier, or `None` where the zone is no secondary.
fn generation(running: &Running) -> Option<u64> {
    let snapshot = running.live.snapshot();
    let zones = running.manager.zones();
    let book = zones.secondary_book(&snapshot, &zone_id("copy.test"), None);
    book.map(|book| book.generation)
}

/// A zone turned on again tries at once, though its copy is inside its refresh: the primary moved
/// to serial 11 while it was off, and the copy follows at once rather than after the refresh of an
/// hour. Break: a zone turned on again that waits for its refresh, as a copy found at the start.
#[tokio::test(start_paused = true)]
async fn a_zone_turned_on_again_tries_at_once() {
    let (primary, running) = one((3600, 600, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let path = meta_path("copy.test");
    let on = meta("copy.test", &[primary.address], "");
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: path.clone(),
            content: off,
        },
    );
    running
        .until(
            "the task lets the zone go",
            Duration::from_secs(10),
            |running| running.state("copy.test") == CopyState::Pending,
        )
        .await;
    primary.set("copy.test", |served| served.serial = 11);
    running.revise("on", Payload::ReplaceFile { path, content: on });
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(running.served("copy.test"), (Some(11), None));
}

/// A zone that is off, and that a revision deletes and the next makes again, still off, before the
/// task reads, takes another generation: the task deletes the files of the copy before, so neither
/// a start nor the zone turned on again takes them. Turned on, the zone asks for AXFR. Break: a
/// zone that the task knows at the same id and apex kept whatever its generation.
#[tokio::test(start_paused = true)]
async fn a_zone_off_that_leaves_and_comes_back_unseen_loses_its_files() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let path = meta_path("copy.test");
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: path.clone(),
            content: off.clone(),
        },
    );
    running
        .until(
            "the task lets the zone go",
            Duration::from_secs(10),
            |running| running.state("copy.test") == CopyState::Pending,
        )
        .await;
    assert!(running.copy_file("copy.test").exists());
    running.revise("gone", Payload::DeleteFile { path: path.clone() });
    running.revise(
        "again",
        Payload::CreateFile {
            path: path.clone(),
            content: off,
        },
    );
    running
        .until(
            "the files of the copy go",
            Duration::from_secs(10),
            |running| !running.copy_file("copy.test").exists(),
        )
        .await;
    let on = meta("copy.test", &[primary.address], "");
    running.revise("on", Payload::ReplaceFile { path, content: on });
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
}

/// A zone that goes off and on, or that leaves and comes back, while its first transfer waits with its temporary
/// file for the lock of the applier. The task follows the zone anew each time, so it deletes that file, also where
/// the generation of the zone stays, as for one that goes off and on. That try is of the zone before, so it serves
/// nothing and counts for nothing, and the next try loads the copy. Breaks: the end of a try matched by the zone
/// alone, or a zone followed anew that keeps the files at its id.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_transfer_whose_file_went_is_done_again() {
    for (way, stays) in [("off and on", true), ("gone and again", false)] {
        let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
        let text = meta("copy.test", &[primary.address], "");
        let running = started(&[("copy.test", text.clone())]);
        let hooks = &running.shared.hooks;
        // Held on purpose across the waits: the load waits on it on its blocking thread.
        let loading = hooks.before_load.lock().unwrap();
        until_stopped("the load before its call of the applier", || {
            hooks.loads.load(Ordering::SeqCst) == 1
        })
        .await;
        assert!(staged(&running, "copy.test"), "{way}");
        let generation = generation(&running);

        let path = meta_path("copy.test");
        let (first, second) = match stays {
            true => {
                let off = meta("copy.test", &[primary.address], "enabled = false\n");
                (
                    Payload::ReplaceFile {
                        path: path.clone(),
                        content: off,
                    },
                    Payload::ReplaceFile {
                        path,
                        content: text,
                    },
                )
            }
            false => (
                Payload::DeleteFile { path: path.clone() },
                Payload::CreateFile {
                    path,
                    content: text,
                },
            ),
        };
        running.revise("first", first);
        until_stopped("the task lets the zone go", || {
            running.report("copy.test").is_none()
        })
        .await;
        running.revise("second", second);
        until_stopped("the task deletes the file of the old try", || {
            running.report("copy.test").is_some() && !staged(&running, "copy.test")
        })
        .await;
        assert_eq!(self::generation(&running) == generation, stays, "{way}");
        assert_eq!(
            (running.ended(), primary.transfers().len()),
            (0, 1),
            "{way}"
        );

        // The next try waits at the primary, so the end of the old one shows alone.
        primary.set("copy.test", |served| served.silent = true);
        drop(loading);
        running.tries_end(1, Duration::from_secs(10)).await;
        let old = running.tried("copy.test").last_try;
        assert!(
            old.is_none(),
            "{way}: the old try counts for nothing: {old:?}"
        );
        assert_eq!(running.served("copy.test").0, None, "{way}");
        primary.set("copy.test", |served| served.silent = false);
        running
            .until("the next copy", Duration::from_secs(300), |running| {
                running.served("copy.test").0 == Some(10)
            })
            .await;
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_eq!(
            (outcome, transfer),
            (CopyOutcome::Loaded, CopyTransferKind::Axfr),
            "{way}: {detail}"
        );
        assert_eq!(running.served("copy.test"), (Some(10), None), "{way}");
        assert!(running.copy_file("copy.test").exists(), "{way}");
    }
}

/// A delete and a remake at the same id, apex and primary, both before the task reads, give the
/// zone another generation in the applier. The first transfer of the zone, with no copy before,
/// ends and is held before its load across both, and the task is held before it reads, so the
/// incarnation of the try is still the one in force. A load sends nothing, so the gate of the
/// channel does not stop it. The lock refuses the load of the old try for its generation: the
/// applier holds no copy and the disk none. Break: a lock that compares no generation.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_lock_refuses_a_try_of_another_generation() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let text = meta("copy.test", &[primary.address], "");
    let running = started(&[("copy.test", text.clone())]);
    running
        .until("the first transfer", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    let loading = running.shared.hooks.before_load.lock().unwrap();
    drop(gate);
    until_stopped("the load before its call of the applier", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    // The test holds the read of the task across its waits on purpose: the task waits on it on
    // its blocking thread, not on this one.
    let reading = running.shared.hooks.before_read.lock().unwrap();
    let path = meta_path("copy.test");
    running.revise("gone", Payload::DeleteFile { path: path.clone() });
    running.revise(
        "again",
        Payload::CreateFile {
            path,
            content: text,
        },
    );
    drop(loading);
    until_stopped("the refusal of the old load", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == 1 && !staged(&running, "copy.test")
    })
    .await;
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    assert!(!running.copy_file("copy.test").exists());
    drop(reading);
    running
        .until(
            "a copy of the zone made again",
            Duration::from_secs(120),
            |running| {
                running
                    .report("copy.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
    assert!(running.copy_file("copy.test").exists());
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
}

/// The read of a revision waits for the lock of the applier with no bound, and no try starts while
/// it waits: the revision in force is newer than the one that the task follows, so a try could ask
/// a primary that left. A revision adds `b.test`, and the witness holds the load of `a.test` under
/// the lock before the task reads the revision. Past `BOOK_WAIT` and past the refresh of `c.test`,
/// no try of `c.test` starts. Let go, the load ends, the task follows `b.test`, and the try of
/// `c.test` runs. Each wait has a bound, and the witness goes before any assert, so a failure never
/// leaves the lock held. Break: a read of the revision that gives up after `BOOK_WAIT`, after which
/// the try of `c.test` starts while the witness holds the lock.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_read_of_a_revision_waits_for_the_lock_and_holds_the_tries() {
    let primary = Primary::new(&[
        (
            "a.test",
            Served {
                timers: (300, 60, 7200),
                ..Served::at(10)
            },
        ),
        ("b.test", Served::at(10)),
        (
            "c.test",
            Served {
                timers: (400, 60, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("a.test", meta("a.test", &[primary.address], "")),
        ("c.test", meta("c.test", &[primary.address], "")),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    let asked = running.shared.hooks.asked.load(Ordering::SeqCst);
    let due = running.tried("a.test").next_check_at.unwrap();
    let c_due = running.tried("c.test").next_check_at.unwrap();
    primary.set("a.test", |served| served.serial = 11);
    // The try of a.test starts while the lock is free, and its transfer waits at the gate. The
    // revision lands while the lock is still free, and the read of the task waits on the hook.
    // Then the load of a.test takes the lock and waits on the witness, and the read goes on and
    // waits for the lock. The test holds the gate, the hook and the witness across its waits on
    // purpose: the primary, the task and the load wait on them, not this thread.
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    running
        .until("the transfer of a.test", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    let reading = running.shared.hooks.before_read.lock().unwrap();
    running.revise(
        "add",
        Payload::CreateFile {
            path: meta_path("b.test"),
            content: meta("b.test", &[primary.address], ""),
        },
    );
    let witness = config::hold_witness_for_tests(&running.manager);
    drop(gate);
    until_stopped("the load of a.test under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
    })
    .await;
    drop(reading);
    // The clock passes the refresh of c.test and `BOOK_WAIT`, and the runtime runs a while of real
    // time with the clock stopped. Each look is kept, and the witness goes before any assert.
    let (ended, queried) = (running.ended(), primary.asked_of("c.test").len());
    let now = running.shared.wall.now();
    let past = c_due.duration_since(now).unwrap() + super::super::BOOK_WAIT;
    tokio::time::advance(past + Duration::from_secs(1)).await;
    let end = std::time::Instant::now() + Duration::from_millis(300);
    let mut started = false;
    while std::time::Instant::now() < end && !started {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
        started = running.ended() != ended || primary.asked_of("c.test").len() != queried;
    }
    let (followed, running_c) = (
        running.report("b.test").is_some(),
        running.report("c.test").is_some_and(|tried| tried.running),
    );
    drop(witness);
    assert!(!started, "a try ended or asked while the read waited");
    assert!(!running_c, "the try of c.test ran while the read waited");
    assert!(!followed, "the task followed b.test before its read ended");
    running
        .until("the copy of b.test", Duration::from_secs(200), |running| {
            running
                .report("b.test")
                .and_then(|tried| tried.last_try)
                .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
        })
        .await;
    assert_eq!(running.last("a.test").0, CopyOutcome::Loaded);
    running
        .until("the try of c.test", Duration::from_secs(200), |_| {
            primary.asked_of("c.test").len() > queried
        })
        .await;
}

/// The read of the book at the start of a try waits for the lock of the applier within the time
/// of the try alone. The witness holds the load of `a.test` under the lock, the try of `b.test`
/// waits for its read, and the clock passes `TRY_LIMIT`: the try fails with the words of the
/// wait. Break: a read at the start of a try with no bound.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_first_read_of_a_try_waits_within_the_try() {
    let primary = Primary::new(&[
        (
            "a.test",
            Served {
                timers: (300, 60, 7200),
                ..Served::at(10)
            },
        ),
        (
            "b.test",
            Served {
                timers: (310, 60, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("a.test", meta("a.test", &[primary.address], "")),
        ("b.test", meta("b.test", &[primary.address], "")),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    let asked = running.shared.hooks.asked.load(Ordering::SeqCst);
    let due = running.tried("a.test").next_check_at.unwrap();
    primary.set("a.test", |served| served.serial = 11);
    // The test holds the witness across its waits on purpose, as above.
    let witness = config::hold_witness_for_tests(&running.manager);
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the load of a.test under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
    })
    .await;
    tokio::time::advance(Duration::from_secs(10)).await;
    until_stopped("the try of b.test", || running.tried("b.test").running).await;
    tokio::time::advance(TRY_LIMIT + Duration::from_secs(1)).await;
    until_stopped("the end of the try of b.test", || running.ended() == 3).await;
    let (outcome, _, detail, _) = running.last("b.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains("did not read within the time of the try"),
        "{detail}"
    );
    drop(witness);
    until_stopped("the end of the load", || running.ended() == 4).await;
}

/// The read of the book at the end of a try waits for the lock of the applier at most
/// `BOOK_WAIT`. The check of `b.test` reads the book, then waits on a silent primary while the
/// witness holds the load of `a.test` under the lock. The check fails, and its read at the end
/// waits, and the try ends once `BOOK_WAIT` passed. Break: a read at the end of a try with no
/// bound.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn the_last_read_of_a_try_waits_at_most_book_wait() {
    let primary = Primary::new(&[
        (
            "a.test",
            Served {
                timers: (302, 60, 7200),
                ..Served::at(10)
            },
        ),
        (
            "b.test",
            Served {
                timers: (300, 60, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("a.test", meta("a.test", &[primary.address], "")),
        ("b.test", meta("b.test", &[primary.address], "")),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    let asked = running.shared.hooks.asked.load(Ordering::SeqCst);
    let due = running.tried("b.test").next_check_at.unwrap();
    primary.set("b.test", |served| served.silent = true);
    primary.set("a.test", |served| served.serial = 11);
    // The test holds the witness across its waits on purpose, as above.
    let witness = config::hold_witness_for_tests(&running.manager);
    let queries = primary.queries();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_millis(500)).await;
    until_stopped("the first query of b.test", || primary.queries() > queries).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    until_stopped("the load of a.test under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
    })
    .await;
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        running.ended(),
        2,
        "the end of the check waits for the lock"
    );
    tokio::time::advance(super::super::BOOK_WAIT + Duration::from_secs(1)).await;
    until_stopped("the end of the try of b.test", || running.ended() == 3).await;
    assert_eq!(running.last("b.test").0, CopyOutcome::Failed);
    drop(witness);
    until_stopped("the end of the load", || running.ended() == 4).await;
}

/// A read of the book against an older revision writes no generation. The task reads with the
/// revision `r1` that it follows. A revision deletes the zone, and a read with `r1` then gives
/// nothing, because the revision in force holds no such zone. A revision makes the zone again at
/// the same apex, and its generation is that revision, not `r1`. The same holds where a revision
/// gives the id another apex. Break: a read that notes the generations of the revision that it is
/// given.
#[tokio::test(start_paused = true)]
async fn a_read_of_an_older_revision_writes_no_generation() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let (id, zones) = (zone_id("copy.test"), running.manager.zones());
    let r1 = running.live.snapshot();
    let first = zones.secondary_book(&r1, &id, None).unwrap().generation;
    let path = meta_path("copy.test");
    let text = meta("copy.test", &[primary.address], "");
    running.revise("gone", Payload::DeleteFile { path: path.clone() });
    assert!(zones.secondary_book(&r1, &id, None).is_none());
    running.revise(
        "again",
        Payload::CreateFile {
            path: path.clone(),
            content: text,
        },
    );
    let r3 = running.live.snapshot();
    let again = zones.secondary_book(&r3, &id, None).unwrap().generation;
    assert_eq!(again, r3.revision);
    assert_ne!(again, first);
    // Another apex at the same id: the read of the revision before gives nothing.
    let other = meta("other.test", &[primary.address], "");
    running.revise(
        "apex",
        Payload::ReplaceFile {
            path,
            content: other,
        },
    );
    assert!(zones.secondary_book(&r3, &id, None).is_none());
    let r4 = running.live.snapshot();
    assert_eq!(
        zones.secondary_book(&r4, &id, None).unwrap().generation,
        r4.revision
    );
}

/// A try of a zone that a revision turns off while the try runs does not load: the zone left the
/// task, and the lock asks the try for its incarnation. The first transfer is held while the
/// zone is turned off, then let go. The lock asks the try, and nothing loads: the applier holds no
/// copy, and the disk none. Break: a try that asks no incarnation.
#[tokio::test(start_paused = true)]
async fn a_try_of_a_zone_turned_off_does_not_load() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running
        .until("the first transfer", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: off,
        },
    );
    running
        .until(
            "the task lets the zone go",
            Duration::from_secs(10),
            |running| running.state("copy.test") == CopyState::Pending,
        )
        .await;
    let asked = running.shared.hooks.asked.load(Ordering::SeqCst);
    drop(gate);
    running
        .until(
            "the lock asks the try",
            Duration::from_secs(10),
            |running| {
                running.shared.hooks.asked.load(Ordering::SeqCst) > asked
                    && !staged(running, "copy.test")
            },
        )
        .await;
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    assert!(!running.copy_file("copy.test").exists());
}

/// A deletion of files that waits for the lock of the applier holds back no other work of the
/// task. A revision deletes `c.test` while the load of a new copy of `a.test` waits at the gate of
/// its primary. The task reads the revision and starts the deletion, which waits on the hook until
/// the witness holds the load under the lock, and then waits for the lock. Meanwhile the task
/// starts the try of `d.test` at its refresh, which panics at once, and takes its end, and the
/// files of `c.test` still stand. Let go, the load ends and the files go. Break: a task that waits
/// for its deletion before it goes on.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_deletion_of_files_that_waits_for_the_lock_holds_back_no_other_work() {
    let primary = Primary::new(&[
        (
            "a.test",
            Served {
                timers: (300, 60, 7200),
                ..Served::at(10)
            },
        ),
        (
            "c.test",
            Served {
                timers: (3600, 600, 7200),
                ..Served::at(10)
            },
        ),
        (
            "d.test",
            Served {
                timers: (400, 60, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("a.test", meta("a.test", &[primary.address], "")),
        ("c.test", meta("c.test", &[primary.address], "")),
        ("d.test", meta("d.test", &[primary.address], "")),
    ]);
    running.tries_end(3, Duration::from_secs(60)).await;
    let asked = running.shared.hooks.asked.load(Ordering::SeqCst);
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    let due = running.tried("a.test").next_check_at.unwrap();
    let d_due = running.tried("d.test").next_check_at.unwrap();
    primary.set("a.test", |served| served.serial = 11);
    // The test holds the gate, the hook and the witness across its waits on purpose: the primary,
    // the task and the load wait on them, not this thread.
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    running
        .until("the transfer of a.test", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    let removing = running.shared.hooks.before_remove.lock().unwrap();
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("c.test"),
        },
    );
    until_stopped("the deletion at its hook", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    let witness = config::hold_witness_for_tests(&running.manager);
    drop(gate);
    until_stopped("the load of a.test under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
    })
    .await;
    drop(removing);
    running
        .shared
        .hooks
        .panic_next
        .store(true, Ordering::SeqCst);
    let now = running.shared.wall.now();
    tokio::time::advance(d_due.duration_since(now).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the end of the try of d.test", || running.ended() == 4).await;
    assert!(running.copy_file("c.test").exists());
    drop(witness);
    running
        .until(
            "the files of c.test go",
            Duration::from_secs(200),
            |running| !running.copy_file("c.test").exists(),
        )
        .await;
    assert_eq!(running.last("a.test").0, CopyOutcome::Loaded);
}

/// One deletion of files runs at a time. The deletion of the files of a zone that a revision
/// deletes is held. A revision makes the zone again, and the clock passes far beyond a turn of the
/// task: no second deletion starts beside the one held, and no try of the zone starts while its
/// files wait to go. Let go, the deletion ends, and the first try of the zone made again loads.
/// Break: a deletion that starts while another runs, which could delete the temporary file of a
/// later try.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn one_deletion_of_files_runs_at_a_time() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    // The test holds the hook across its waits on purpose: the deletion waits on it on its
    // blocking thread, not on this one.
    let held = running.shared.hooks.before_remove.lock().unwrap();
    let path = meta_path("copy.test");
    running.revise("gone", Payload::DeleteFile { path: path.clone() });
    until_stopped("the deletion at its hook", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    running.revise(
        "again",
        Payload::CreateFile {
            path,
            content: meta("copy.test", &[primary.address], ""),
        },
    );
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(60)).await;
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        running.shared.hooks.removes.load(Ordering::SeqCst),
        removes + 1
    );
    assert_eq!(primary.transfers(), vec![RecordType::AXFR]);
    drop(held);
    running
        .until(
            "the copy of the zone made again",
            Duration::from_secs(200),
            |running| {
                running
                    .report("copy.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
    assert!(running.copy_file("copy.test").exists());
}

/// A zone that the revision in force holds at another apex than the snapshot that the task reads
/// has no generation for that snapshot: the task does not follow it, reads again, and follows the
/// zone at its new apex. The first read of the task is held while a revision gives the zone
/// another apex, so no transfer of the apex before reaches the primary. Break: a zone of no
/// generation followed as a zone of the generation 0.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_zone_of_no_generation_is_not_followed() {
    let primary = Primary::new(&[
        ("copy.test", Served::at(10)),
        ("other.test", Served::at(10)),
    ])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    // The first read of the task waits on the hook, which this thread takes before it yields,
    // with the snapshot of the start.
    let reading = running.shared.hooks.before_read.lock().unwrap();
    until_stopped("the first read at its hook", || {
        running.shared.hooks.reads.load(Ordering::SeqCst) == 1
    })
    .await;
    running.revise(
        "apex",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("other.test", &[primary.address], ""),
        },
    );
    drop(reading);
    running
        .until(
            "a copy of the zone at its new apex",
            Duration::from_secs(200),
            |running| {
                running
                    .report("copy.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
    assert_eq!(primary.transfers_of("copy.test"), 0);
    assert_eq!(primary.transfers_of("other.test"), 1);
}

/// A zone that is off, and that a revision deletes and makes again, off, before the first turn of
/// the task, loses the files of its copy before. The start read the copy, the deletion of the zone
/// drops it from the applier, and the first read meets the zone made again, off, with no copy: its
/// files go. A start after it holds no copy, and the zone turned on asks for AXFR. Break: a zone
/// met for the first time that is off keeps the files at its id.
#[tokio::test(start_paused = true)]
async fn an_off_zone_made_again_before_the_first_read_loses_its_files() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let running = running.restarted().await;
    // The revisions land before the first turn of the task, which reads the zone off.
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_some()
    );
    let path = meta_path("copy.test");
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise("gone", Payload::DeleteFile { path: path.clone() });
    running.revise(
        "again",
        Payload::CreateFile {
            path: path.clone(),
            content: off,
        },
    );
    running
        .until(
            "the files of the copy go",
            Duration::from_secs(10),
            |running| !running.copy_file("copy.test").exists(),
        )
        .await;
    let running = running.restarted().await;
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    let on = meta("copy.test", &[primary.address], "");
    running.revise("on", Payload::ReplaceFile { path, content: on });
    running
        .until(
            "a copy of the zone turned on",
            Duration::from_secs(120),
            |running| {
                running
                    .report("copy.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
}
