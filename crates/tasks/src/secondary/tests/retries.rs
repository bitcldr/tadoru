//! The retry of a deletion of files that failed or panicked, and what the report of the zone says
//! meanwhile, a load and a check of a zone turned off before the task follows, a zone of no
//! generation, and a copy that the start left out.

use super::*;

/// Whether the directory of `apex` holds a temporary file of a copy.
fn staged(running: &Running, apex: &str) -> bool {
    let directory = running.copy_file(apex).parent().unwrap().to_path_buf();
    std::fs::read_dir(&directory).is_ok_and(|mut names| {
        names
            .any(|name| name.is_ok_and(|name| name.file_name().to_string_lossy().ends_with(".tmp")))
    })
}

/// Let the task and its jobs run `count` times with the clock stopped.
async fn yields(count: usize) {
    for _ in 0..count {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A deletion of files that fails waits for `REMOVAL_RETRY` before the next one, and the task goes
/// on with its other work meanwhile. The deletion of the files of `x.test` fails each time. For
/// 59 seconds after the first failure no second deletion starts, and the try of `y.test` runs at
/// its refresh. Past 60 seconds the second deletion starts. Break: a deletion that starts again as
/// soon as the one that failed ends.
#[tokio::test(start_paused = true)]
async fn a_deletion_that_failed_waits_for_the_retry() {
    let primary = Primary::new(&[
        ("x.test", Served::at(10)),
        (
            "y.test",
            Served {
                timers: (60, 10, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("x.test", meta("x.test", &[primary.address], "")),
        (
            "y.test",
            meta(
                "y.test",
                &[primary.address],
                "min_refresh = 60\nmin_retry = 10\n",
            ),
        ),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    let y_due = running.tried("y.test").next_check_at.unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    *running.shared.hooks.fail_remove.lock().unwrap() = Some(zone_id("x.test"));
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("x.test"),
        },
    );
    until_stopped("the first deletion", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    yields(50).await;
    let failed = running.shared.wall.now();
    for _ in 0..59 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yields(5).await;
    }
    assert_eq!(
        running.shared.hooks.removes.load(Ordering::SeqCst),
        removes + 1
    );
    assert!(y_due < failed + Duration::from_secs(59));
    assert_eq!(running.ended(), 3, "the try of y.test ran meanwhile");
    tokio::time::advance(Duration::from_secs(2)).await;
    until_stopped("the second deletion", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 2
    })
    .await;
    assert!(running.copy_file("x.test").exists());
}

/// A deletion of files that panics keeps its zones to delete, and the next one, after the retry,
/// deletes their files. Break: a panic of the deletion taken as a stop of the server, which drops
/// its zones.
#[tokio::test(start_paused = true)]
async fn a_deletion_that_panics_is_tried_again() {
    let (_primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    running
        .shared
        .hooks
        .panic_remove
        .store(true, Ordering::SeqCst);
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    until_stopped("the deletion that panics", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    yields(50).await;
    assert!(running.copy_file("copy.test").exists());
    running
        .until(
            "the files go after the retry",
            Duration::from_secs(120),
            |running| !running.copy_file("copy.test").exists(),
        )
        .await;
    assert_eq!(
        running.shared.hooks.removes.load(Ordering::SeqCst),
        removes + 2
    );
}

/// A load of a try whose zone a revision turns off, before the task follows that revision, is
/// refused under the lock: the zone is off, though its generation and the incarnation of the try
/// hold. The first transfer is held at the gate, the task is held at its read, and the revision
/// turns the zone off. Let go, the load changes nothing. Break: a lock that does not ask whether
/// the zone is on.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_load_of_a_zone_turned_off_is_refused() {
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
    // The test holds the read of the task across its waits on purpose: the task waits on it on
    // its blocking thread, not on this one.
    let reading = running.shared.hooks.before_read.lock().unwrap();
    let (reads, asked) = (
        running.shared.hooks.reads.load(Ordering::SeqCst),
        running.shared.hooks.asked.load(Ordering::SeqCst),
    );
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: off,
        },
    );
    until_stopped("the read of the revision at its hook", || {
        running.shared.hooks.reads.load(Ordering::SeqCst) == reads + 1
    })
    .await;
    drop(gate);
    until_stopped("the refusal of the load", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
            && !staged(&running, "copy.test")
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
}

/// A check of a try whose zone a revision turns off, before the task follows that revision, is
/// refused under the lock, and moves no deadline. The check is held before its call, the task is
/// held at its read, and the revision turns the zone off. Break: a lock that does not ask whether
/// the zone is on.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_check_of_a_zone_turned_off_is_refused() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let deadline = running.deadline("copy.test");
    let due = running.tried("copy.test").next_check_at.unwrap();
    // The test holds the hooks across its waits on purpose: the check and the task wait on them on
    // their blocking threads, not on this one.
    let check = running.shared.hooks.before_check.lock().unwrap();
    let checks = running.shared.hooks.checks.load(Ordering::SeqCst);
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the check at its hook", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) == checks + 1
    })
    .await;
    let reading = running.shared.hooks.before_read.lock().unwrap();
    let (reads, asked) = (
        running.shared.hooks.reads.load(Ordering::SeqCst),
        running.shared.hooks.asked.load(Ordering::SeqCst),
    );
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: off,
        },
    );
    until_stopped("the read of the revision at its hook", || {
        running.shared.hooks.reads.load(Ordering::SeqCst) == reads + 1
    })
    .await;
    drop(check);
    until_stopped("the check under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == asked + 1
    })
    .await;
    assert_eq!(running.deadline("copy.test"), deadline);
    drop(reading);
}

/// A zone of no generation for the snapshot that the task reads starts no try. The first read of
/// the task is held while a revision gives the zone another apex, and each read after it fails, so
/// the task cannot follow the zone at its new apex. No query of the apex before reaches the
/// primary. Break: a zone of no generation followed as a zone of the generation 0.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_zone_of_no_generation_starts_no_try() {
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
    running
        .shared
        .hooks
        .fail_reads_from
        .store(2, Ordering::SeqCst);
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
            "a few turns of the task",
            Duration::from_secs(200),
            |running| running.shared.hooks.reads.load(Ordering::SeqCst) >= 3,
        )
        .await;
    let asked = primary
        .asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, _, apex)| apex == "copy.test")
        .count();
    assert_eq!(asked, 0);
}

/// A copy that the start leaves out, because the set refuses it, goes at the first read of the
/// task, and the zone transfers anew. The copy on the disk holds an alias that a primary zone names
/// as its MX exchange, so the start leaves it out. Break: a zone met for the first time with no
/// copy in the applier that keeps the files at its id.
#[tokio::test(start_paused = true)]
async fn a_copy_that_the_start_left_out_goes_at_the_first_read() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: PathBuf::from(format!("zones/third-test/{name}")),
        content: content.into(),
    };
    running.revise(
        "third",
        Payload::Batch(vec![
            file("zone.toml", "name = \"third.test\"\nkind = \"primary\"\n"),
            file(
                "records.zone",
                "$TTL 300\n@ IN SOA ns.third.test. admin.third.test. (1 3600 600 604800 300)\n\
                 @ IN NS ns.third.test.\nns IN A 192.0.2.7\n@ IN MX 10 host.copy.test.\n",
            ),
        ]),
    );
    let text = "\
;tadoru secondary copy, form 1\n;serial=11\n;from=192.0.2.53:53\n\
;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
copy.test. 300 IN SOA ns.copy.test. admin.copy.test. 11 300 60 7200 300\n\
copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.250\n\
host.copy.test. 300 IN CNAME ns.copy.test.\n";
    let (_, aliased) =
        zone::copy::Copy::read(zone_id("copy.test"), primary::name("copy.test"), text).unwrap();
    zone_store::secondary_copies::stage(
        &running.shared.state_root,
        &zone_id("copy.test"),
        &aliased,
        primary.address,
        wall_start(),
        // Far past the clock of the start after it, so the start judges the copy rather than
        // expire it.
        wall_start() + Duration::from_secs(400 * 86_400),
        zone::copy::CopyMark::Off,
    )
    .unwrap()
    .install()
    .unwrap();
    primary.set("copy.test", |served| served.refused = true);
    let running = running.restarted().await;
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    assert!(running.copy_file("copy.test").exists());
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(!running.copy_file("copy.test").exists());
}

/// A retried deletion that waits lets the task sleep: its end wakes the task. The deletion of
/// `x.test` fails, and its retry, 60 seconds later, is held. The task turns only a few times while
/// it waits, and the timer of `y.test` still starts its try. Break: a sleep that counts the retry
/// of a zone whose deletion runs, so the task wakes at once, again and again.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_retried_deletion_that_waits_lets_the_task_sleep() {
    let primary = Primary::new(&[
        ("x.test", Served::at(10)),
        (
            "y.test",
            Served {
                timers: (60, 10, 7200),
                ..Served::at(10)
            },
        ),
    ])
    .await;
    let running = started(&[
        ("x.test", meta("x.test", &[primary.address], "")),
        (
            "y.test",
            meta(
                "y.test",
                &[primary.address],
                "min_refresh = 60\nmin_retry = 10\n",
            ),
        ),
    ]);
    running.tries_end(2, Duration::from_secs(60)).await;
    *running.shared.hooks.fail_remove.lock().unwrap() = Some(zone_id("x.test"));
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("x.test"),
        },
    );
    until_stopped("the first deletion", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    yields(50).await;
    // The test holds the hook across its waits on purpose: the retry waits on it on its blocking
    // thread, not on this one.
    let held = running.shared.hooks.before_remove.lock().unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    until_stopped("the retry at its hook", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 2
    })
    .await;
    yields(50).await;
    let turns = running.shared.hooks.turns.load(Ordering::SeqCst);
    yields(200).await;
    let more = running.shared.hooks.turns.load(Ordering::SeqCst) - turns;
    assert!(
        more <= 5,
        "the task turned {more} times while the retry waits"
    );
    let ended = running.ended();
    tokio::time::advance(Duration::from_secs(61)).await;
    until_stopped("a try of y.test", || running.ended() > ended).await;
    assert_eq!(running.last("y.test").0, CopyOutcome::Current);
    drop(held);
}

/// A zone whose deletion keeps failing holds back no deletion and no first try of another zone.
/// The deletion of `x.test` fails each time. A revision then adds `z.test`, whose deletion of a
/// left copy starts at once, and its first try loads well inside the retry of `x.test`. Break: a
/// failure of one zone that holds back the deletions of every zone.
#[tokio::test(start_paused = true)]
async fn a_failing_deletion_holds_back_no_other_zone() {
    let primary = Primary::new(&[("x.test", Served::at(10)), ("z.test", Served::at(10))]).await;
    let running = started(&[("x.test", meta("x.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    *running.shared.hooks.fail_remove.lock().unwrap() = Some(zone_id("x.test"));
    let removes = running.shared.hooks.removes.load(Ordering::SeqCst);
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("x.test"),
        },
    );
    until_stopped("the first deletion", || {
        running.shared.hooks.removes.load(Ordering::SeqCst) == removes + 1
    })
    .await;
    yields(50).await;
    running.revise(
        "add",
        Payload::CreateFile {
            path: meta_path("z.test"),
            content: meta("z.test", &[primary.address], ""),
        },
    );
    running
        .until(
            "the first copy of z.test",
            Duration::from_secs(10),
            |running| {
                running
                    .report("z.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
}

/// A zone whose files from before cannot go takes no try, and its last try says why, with the
/// words of the failure, so the report shows what holds it back. Once the deletion works, at the
/// retry, its first copy loads. Break: keep the failure in the log alone, and the report of the
/// zone shows no try at all.
#[tokio::test(start_paused = true)]
async fn a_zone_whose_old_files_cannot_go_says_why_in_its_last_try() {
    let primary = Primary::new(&[("x.test", Served::at(10)), ("z.test", Served::at(10))]).await;
    let running = started(&[("x.test", meta("x.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    *running.shared.hooks.fail_remove.lock().unwrap() = Some(zone_id("z.test"));
    running.revise(
        "add",
        Payload::CreateFile {
            path: meta_path("z.test"),
            content: meta("z.test", &[primary.address], ""),
        },
    );
    running
        .until(
            "the failure in the report",
            Duration::from_secs(10),
            |running| {
                running
                    .report("z.test")
                    .and_then(|tried| tried.last_try)
                    .is_some()
            },
        )
        .await;
    let (outcome, transfer, detail, _) = running.last("z.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::None)
    );
    assert!(
        detail.contains("must go before a transfer")
            && detail.contains("a test fails this deletion"),
        "{detail}"
    );
    *running.shared.hooks.fail_remove.lock().unwrap() = None;
    tokio::time::advance(Duration::from_secs(61)).await;
    running
        .until(
            "the first copy of z.test",
            Duration::from_secs(10),
            |running| {
                running
                    .report("z.test")
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Loaded)
            },
        )
        .await;
}

/// On a system with no `openat2`, a check write and a stage over the copy are refused. Each try
/// that meets the refusal ends `failed` with words that name `openat2` and say that the copy runs
/// out at its deadline, not "the log says why", and the refusal logs at error. Break: speak a held
/// back refusal as any other, and the last try says only that the log says why.
#[tokio::test(start_paused = true)]
async fn a_held_back_check_or_stage_says_why_in_its_last_try() {
    use super::super::attempt::{held_back, spoken_place};
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    *running.shared.hooks.held_back.lock().unwrap() = Some(zone_id("copy.test"));
    let says = |detail: &str| {
        assert!(
            detail.contains("openat2") && detail.contains("runs out at its deadline"),
            "{detail}"
        );
    };
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains("the check of the copy could not be written"),
        "{detail}"
    );
    says(&detail);
    primary.set("copy.test", |served| served.serial = 11);
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    says(&detail);
    assert!(!detail.contains("The log says why"), "{detail}");
    // The level of the log: a held back refusal is an error, any other a warning.
    let place = zone_store::secondary_copies::PlaceError::NoBeneath(PathBuf::from("copy-test"));
    assert!(held_back(&place));
    let other = zone_store::secondary_copies::PlaceError::Io {
        path: PathBuf::from("copy-test"),
        source: std::io::Error::other("a full disk"),
    };
    assert!(!held_back(&other));
    assert_eq!(
        spoken_place(&zone_id("copy.test"), &other, &other),
        "the copy was not kept on the disk. The log says why"
    );
}
