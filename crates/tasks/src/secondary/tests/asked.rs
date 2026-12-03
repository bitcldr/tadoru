//! What the lock of the applier decides for a try: a check that waited for the lock past the end
//! of its try changes nothing, and the deadline of a load and of a check follows the bounds in
//! force under the lock, after a revision that lowered them while the try ran.

use super::*;

/// The bounds of `zone.toml` of these tests, with `max_refresh` as given. With the SOA timers of
/// [`TIMERS`], a `max_refresh` of 600 gives an expire of 1,200, and one of 300 gives 600.
fn bounds(max_refresh: u32) -> String {
    format!("min_refresh = 120\nmax_refresh = {max_refresh}\nmin_retry = 30\nmax_retry = 900\n")
}

/// The refresh, the retry and the expire of the SOA of the zones of these tests, which the bounds
/// hold: the refresh and the retry clamp, and the expire is the two of them.
const TIMERS: (u32, u32, u32) = (100_000, 5000, 50);

/// The text of `secondary.checked` of `apex`, or `None`.
fn checked_text(running: &Running, apex: &str) -> Option<String> {
    let path =
        zone_store::secondary_copies::checked_path(&running.shared.state_root, &zone_id(apex));
    std::fs::read_to_string(path).ok()
}

/// A check that waits for the lock of the applier past the end of its try changes nothing. The
/// check of `b.test` is held before its call of the applier. The witness is held, so the load of
/// a new copy of `a.test` then waits under the lock. The check goes on and waits for the lock,
/// the clock passes the end of its try, and the witness is let go. The check finds its try late
/// under the lock: the deadline and `secondary.checked` of `b.test` stay as they were, and the try
/// fails. Break: a lock that does not ask whether the try holds.
#[tokio::test(start_paused = true)]
// The test holds the locks of the hook and of the witness across its waits on purpose: the check
// and the load wait on them on their blocking threads, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_check_that_waits_past_its_try_changes_nothing() {
    let primary = Primary::new(&[
        (
            "a.test",
            Served {
                timers: (310, 60, 7200),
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
    let (deadline, checked) = (running.deadline("b.test"), checked_text(&running, "b.test"));
    let due = running.tried("b.test").next_check_at.unwrap();
    primary.set("a.test", |served| served.serial = 11);
    let check = running.shared.hooks.before_check.lock().unwrap();
    let witness = config::hold_witness_for_tests(&running.manager);
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the check of b.test before its call", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let directory = running.copy_file("a.test").parent().unwrap().to_path_buf();
    until_stopped("the load of a.test", || {
        std::fs::read_dir(&directory).is_ok_and(|mut names| {
            names.any(|name| {
                name.is_ok_and(|name| name.file_name().to_string_lossy().ends_with(".tmp"))
            })
        })
    })
    .await;
    // The lock asked the two first loads and now the load of a.test, once it took the lock and
    // before its wait on the witness.
    until_stopped("the load of a.test under the lock", || {
        running.shared.hooks.asked.load(Ordering::SeqCst) == 3
    })
    .await;
    drop(check);
    tokio::time::advance(TRY_LIMIT + Duration::from_secs(60)).await;
    drop(witness);
    until_stopped("the end of both tries", || running.ended() == 4).await;
    let (outcome, _, detail, _) = running.last("b.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("past the deadline of its try"), "{detail}");
    assert_eq!(running.deadline("b.test"), deadline);
    assert_eq!(checked_text(&running, "b.test"), checked);
    assert_eq!(running.last("a.test").0, CopyOutcome::Loaded);
    assert_eq!(running.served("a.test"), (Some(11), None));
}

/// The deadline of a load follows the bounds in force under the lock. The transfer of a new copy
/// is held while a revision lowers `max_refresh` from 600 to 300, so the expire after the clamps
/// falls from 1,200 to 600, and the load sets 600, in the book and in the header of the copy.
/// Break: the deadline of the bounds of the start of the try, which gives 1,200, or a header left
/// with it.
#[tokio::test(start_paused = true)]
async fn a_load_takes_the_bounds_in_force_under_the_lock() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: TIMERS,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], &bounds(600)),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (_, _, _, loaded) = running.last("copy.test");
    about(running.deadline("copy.test"), loaded, 1200);
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    primary.set("copy.test", |served| served.serial = 11);
    running
        .until("the held transfer", Duration::from_secs(700), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    running.revise(
        "lower",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], &bounds(300)),
        },
    );
    // The revision starts one more try at once, which a silent primary fails, so it moves no
    // deadline.
    primary.set("copy.test", |served| served.silent = true);
    drop(gate);
    running.tries_end(2, Duration::from_secs(10)).await;
    let (outcome, _, _, loaded) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded);
    assert_eq!(running.served("copy.test"), (Some(11), None));
    about(running.deadline("copy.test"), loaded, 600);
    // The header of the copy on the disk holds the deadline that the lock set.
    let text = std::fs::read_to_string(running.copy_file("copy.test")).unwrap();
    let header = zone::copy::CopyHeader::read(&text).unwrap();
    assert_eq!(header.expires(), running.deadline("copy.test"));
}

/// The deadline of a check follows the bounds in force under the lock. The check is held before
/// its call of the applier while a revision lowers `max_refresh` from 600 to 300, and the check
/// sets the expire of 600. Break: the deadline of other bounds than those in force.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the check waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_check_takes_the_bounds_in_force_under_the_lock() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: TIMERS,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[(
        "copy.test",
        meta("copy.test", &[primary.address], &bounds(600)),
    )]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (_, _, _, loaded) = running.last("copy.test");
    about(running.deadline("copy.test"), loaded, 1200);
    let due = running.tried("copy.test").next_check_at.unwrap();
    let held = running.shared.hooks.before_check.lock().unwrap();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
    until_stopped("the check at its call of the applier", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    running.revise(
        "lower",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], &bounds(300)),
        },
    );
    primary.set("copy.test", |served| served.silent = true);
    drop(held);
    until_stopped("the end of the check", || running.ended() == 2).await;
    let (outcome, transfer, _, checked) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    about(running.deadline("copy.test"), checked, 600);
}
