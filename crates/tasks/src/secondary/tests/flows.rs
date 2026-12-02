//! The tries over time: IXFR then AXFR, the places of a primary, a try that panics, a try that
//! waits for its load, a zone that is off, the files of a zone that leaves and comes back, and the
//! wait of a zone with no copy.

use super::*;

/// The differences of an IXFR apply to the copy, and the copy loads by IXFR at 11. Differences
/// that do not apply, a deletion of a record that the copy does not hold, make the try ask for
/// AXFR once from the same primary, and the copy loads at 12. Break: the try fails the primary at
/// a fault of the apply.
#[tokio::test(start_paused = true)]
async fn an_ixfr_loads_and_a_fault_of_its_apply_asks_for_axfr() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::Differences(vec![(10, 11)]);
    });
    running.tries_end(2, Duration::from_secs(400)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Ixfr)
    );
    assert!(detail.ends_with("gave serial 11 by IXFR"), "{detail}");
    assert_eq!(running.served("copy.test"), (Some(11), None));

    primary.set("copy.test", |served| {
        served.serial = 12;
        served.ixfr = Ixfr::Deleting(5);
    });
    running.tries_end(3, Duration::from_secs(400)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert_eq!(running.served("copy.test"), (Some(12), None));
    let (axfr, ixfr) = (RecordType::AXFR, RecordType::IXFR);
    assert_eq!(primary.transfers(), vec![axfr, ixfr, ixfr, axfr]);
}

/// Three zones of one primary try at once, and two transfers take its places. The third zone
/// waits for a free place and does not connect, and it loads once the first two end. Break: no
/// bound of the places of a primary.
#[tokio::test(start_paused = true)]
async fn a_primary_full_of_places_makes_a_zone_wait() {
    let apexes = ["a.test", "b.test", "c.test"];
    let served: Vec<(&str, Served)> = apexes.iter().map(|apex| (*apex, Served::at(10))).collect();
    let primary = Primary::new(&served).await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let zones: Vec<(&str, String)> = apexes
        .iter()
        .map(|apex| (*apex, meta(apex, &[primary.address], "")))
        .collect();
    let running = started(&zones);
    running
        .until(
            "two transfers and three tries",
            Duration::from_secs(10),
            |running| {
                primary.open.load(Ordering::SeqCst) == 2
                    && apexes
                        .iter()
                        .all(|apex| running.report(apex).is_some_and(|tried| tried.running))
            },
        )
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(primary.transfers().len(), 2, "the third waits for a place");
    assert_eq!(running.ended(), 0);
    drop(gate);
    running.tries_end(3, Duration::from_secs(60)).await;
    for apex in apexes {
        assert_eq!(running.last(apex).0, CopyOutcome::Loaded, "{apex}");
    }
    assert_eq!(primary.most.load(Ordering::SeqCst), 2);
    assert_eq!(primary.transfers().len(), 3);
}

/// A try that panics fails as any failure does, for the zone that it started for: the zone holds
/// no copy, so the next try waits `min_retry`, and that one loads. Break: a panic that leaves the
/// zone running, so no try starts again.
#[tokio::test(start_paused = true)]
async fn a_try_that_panics_fails_and_the_retry_loads() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started_with(
        &[("copy.test", meta("copy.test", &[primary.address], ""))],
        |hooks, _| hooks.panic_next.store(true, Ordering::SeqCst),
    );
    running.tries_end(1, Duration::from_secs(5)).await;
    let (outcome, transfer, detail, failed) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::None)
    );
    assert_eq!(detail, "the try stopped without an answer");
    assert_eq!(running.state("copy.test"), CopyState::Unloaded);
    let tried = running.tried("copy.test");
    assert!(!tried.running);
    assert_eq!(tried.next_check_at, Some(failed + Duration::from_secs(60)));
    assert_eq!(primary.queries(), 0);
    running.tries_end(2, Duration::from_secs(120)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    assert_eq!(running.state("copy.test"), CopyState::Fresh);
}

/// Wait for `done` with the clock stopped, through the yields of the runtime alone, at most 20
/// seconds of real time: a load that waits on a lock stops the clock, so a sleep would never end.
async fn until_stopped(what: &str, done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < end, "waited for {what}");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A try waits for a load that started to its end, past `TRY_LIMIT` too. The witness is held, so
/// the load of the first copy waits under the lock of the applier. The clock passes the limit of
/// the try, and the try still runs. Once the witness is let go, the load ends, and the try ends
/// with its outcome. Break: the wait for the load bounded by the deadline of the try.
#[tokio::test(start_paused = true)]
async fn a_try_waits_for_its_load_past_its_limit() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let held = config::hold_witness_for_tests(&running.manager);
    let directory = running
        .copy_file("copy.test")
        .parent()
        .unwrap()
        .to_path_buf();
    until_stopped("the temporary file of the copy", || {
        std::fs::read_dir(&directory).is_ok_and(|mut names| {
            names.any(|name| {
                name.is_ok_and(|name| name.file_name().to_string_lossy().ends_with(".tmp"))
            })
        })
    })
    .await;
    tokio::time::advance(TRY_LIMIT + Duration::from_secs(60)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(running.ended(), 0);
    assert!(running.tried("copy.test").running);
    drop(held);
    until_stopped("the end of the try", || running.ended() == 1).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));
}

/// A zone that is off runs no try: an hour passes with no query to its primary, and the task does
/// not follow it. Turned on, it is tried at once and loads. Turned off again past the deadline of
/// its copy, it asks nothing more. Turned on again, a try starts at once, and the copy that it kept
/// is current, with a new deadline. Break: a zone that is off followed as one that is on.
#[tokio::test(start_paused = true)]
async fn a_zone_that_is_off_runs_no_try() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (30, 5, 10),
            ..Served::at(10)
        },
    )])
    .await;
    let off = meta("copy.test", &[primary.address], "enabled = false\n");
    let on = meta("copy.test", &[primary.address], "");
    let running = started(&[("copy.test", off.clone())]);
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(primary.queries(), 0);
    assert_eq!(running.state("copy.test"), CopyState::Pending);
    let path = meta_path("copy.test");
    running.revise(
        "on",
        Payload::ReplaceFile {
            path: path.clone(),
            content: on.clone(),
        },
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, _, loaded) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded);
    running.revise(
        "off",
        Payload::ReplaceFile {
            path: path.clone(),
            content: off,
        },
    );
    let asked = primary.queries();
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(primary.queries(), asked);
    assert_eq!(running.state("copy.test"), CopyState::Pending);
    assert!(running.deadline("copy.test") < running.shared.wall.now());
    running.revise("on-again", Payload::ReplaceFile { path, content: on });
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, _, checked) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    assert!(span(loaded, checked) >= 400);
    about(running.deadline("copy.test"), checked, 360);
    assert_eq!(running.served("copy.test"), (Some(10), None));
}

/// The files of a zone that leaves the revision go, and a zone made again at its id takes no
/// stale copy. A copy loads; a revision deletes the zone, and the task deletes `secondary.zone` and
/// `secondary.checked`. A stale copy at serial 5 then waits at the id. A revision makes the zone
/// again, and the task deletes the stale copy before its first try, which the primary refuses. The
/// next try asks for AXFR, as for a zone with no copy, and loads 10. Break: a zone that a revision
/// adds keeps the copy left at its id.
#[tokio::test(start_paused = true)]
async fn the_files_of_a_zone_that_leaves_go_and_it_comes_back_with_no_copy() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let copy = running.copy_file("copy.test");
    let checked = zone_store::secondary_copies::checked_path(
        &running.shared.state_root,
        &zone_id("copy.test"),
    );
    assert!(copy.exists() && checked.exists());
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    running
        .until("the files of the copy go", Duration::from_secs(5), |_| {
            !copy.exists() && !checked.exists()
        })
        .await;
    assert_eq!(running.state("copy.test"), CopyState::Pending);

    let text = "\
;tadoru secondary copy, form 1\n;serial=5\n;from=192.0.2.53:53\n\
;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
copy.test. 300 IN SOA ns.copy.test. admin.copy.test. 5 300 60 7200 300\n\
copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.250\n";
    let (_, stale) =
        zone::copy::Copy::read(zone_id("copy.test"), primary::name("copy.test"), text).unwrap();
    zone_store::secondary_copies::stage(
        &running.shared.state_root,
        &zone_id("copy.test"),
        &stale,
        primary.address,
        wall_start(),
        wall_start() + Duration::from_secs(7200),
        zone::copy::CopyMark::Off,
    )
    .unwrap()
    .install()
    .unwrap();
    assert!(copy.exists());
    primary.set("copy.test", |served| served.refused = true);
    running.revise(
        "again",
        Payload::CreateFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], ""),
        },
    );
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(!copy.exists(), "the stale copy went before the first try");
    primary.set("copy.test", |served| served.refused = false);
    running.tries_end(3, Duration::from_secs(120)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
}

/// A zone with no copy waits `min_retry` after its first failure, and each later failure doubles
/// the wait: 60, 120, then 240 seconds. Break: the wait of a zone with no copy that does not
/// double.
#[tokio::test(start_paused = true)]
async fn a_zone_with_no_copy_doubles_its_wait() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            refused: true,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    for (count, wait) in [(1, 60), (2, 120), (3, 240)] {
        running.tries_end(count, Duration::from_secs(300)).await;
        let (outcome, _, detail, failed) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Failed);
        assert!(detail.contains("REFUSED"), "{detail}");
        assert_eq!(
            running.tried("copy.test").next_check_at,
            Some(failed + Duration::from_secs(wait)),
            "try {count}"
        );
        assert_eq!(running.state("copy.test"), CopyState::Unloaded);
    }
}

/// A revision that changes the primaries while a try runs drops the copy of the primary that left,
/// and starts one more try at once, with the new primary. The transfer from the first primary is
/// held until the revision lands, so its load finds the primary gone, and the one from the second
/// until the test read the first try. Break: no try after the one that ran, so the zone waits
/// `min_retry`.
#[tokio::test(start_paused = true)]
async fn a_revision_that_changes_the_primaries_starts_one_more_try() {
    let first = Primary::new(&[("copy.test", Served::at(10))]).await;
    let second = Primary::new(&[("copy.test", Served::at(10))]).await;
    let gate = Arc::clone(&first.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let later = Arc::clone(&second.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let running = started(&[("copy.test", meta("copy.test", &[first.address], ""))]);
    running
        .until(
            "the transfer from the first primary",
            Duration::from_secs(10),
            |_| first.open.load(Ordering::SeqCst) == 1,
        )
        .await;
    running.revise(
        "primaries",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[second.address], ""),
        },
    );
    drop(gate);
    running.tries_end(1, Duration::from_secs(10)).await;
    let (outcome, _, detail, failed) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(detail.contains("no longer name"), "{detail}");
    running
        .until(
            "the transfer from the second primary",
            Duration::from_secs(10),
            |_| second.open.load(Ordering::SeqCst) == 1,
        )
        .await;
    drop(later);
    running.tries_end(2, Duration::from_secs(10)).await;
    let (outcome, _, detail, loaded) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded);
    assert!(detail.starts_with(&second.address.to_string()), "{detail}");
    assert!(span(failed, loaded) < 10);
    assert_eq!(running.served("copy.test"), (Some(10), None));
}
