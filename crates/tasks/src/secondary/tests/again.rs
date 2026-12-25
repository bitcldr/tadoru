//! A zone that leaves and comes back while a try runs or while the task does not look, a copy
//! left at the start, IXFR refused with a code, the wake at a deadline, and a zone that comes due
//! while the places are full.

use super::*;

/// Whether the disk holds the copy of `apex` wherever the applier holds one.
fn disk_follows_book(running: &Running, apex: &str) -> bool {
    running.manager.zones().held_copy(&zone_id(apex)).is_none() || running.copy_file(apex).exists()
}

/// A stale copy of `copy.test` at serial 5, put in place under `state_root` as a load puts one.
fn plant_stale_copy(state_root: &std::path::Path, from: SocketAddr) {
    let text = "\
;tadoru secondary copy, form 1\n;serial=5\n;from=192.0.2.53:53\n\
;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
copy.test. 300 IN SOA ns.copy.test. admin.copy.test. 5 300 60 7200 300\n\
copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.250\n";
    let (_, stale) =
        zone::copy::Copy::read(zone_id("copy.test"), primary::name("copy.test"), text).unwrap();
    zone_store::secondary_copies::stage(
        state_root,
        &zone_id("copy.test"),
        &stale,
        from,
        wall_start(),
        wall_start() + Duration::from_secs(7200),
        zone::copy::CopyMark::Off,
    )
    .unwrap()
    .install()
    .unwrap();
}

/// A try of a zone that a revision deletes and another makes again at the same apex runs on, and
/// its load comes to the lock after the task followed the zone made again. The lock asks the try
/// whether it holds, and the try started for the zone before, so nothing loads: the applier holds
/// no copy, and the disk holds none. The end of the old try counts for nothing, and the zone made
/// again asks for AXFR. Break: a lock that asks no incarnation, or the end of a try matched by the
/// apex of the zone alone.
#[tokio::test(start_paused = true)]
async fn an_old_try_does_not_load_for_a_zone_made_again() {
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
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    running
        .until(
            "the task lets the zone go",
            Duration::from_secs(10),
            |running| running.state("copy.test") == CopyState::Pending,
        )
        .await;
    running.revise(
        "again",
        Payload::CreateFile {
            path: meta_path("copy.test"),
            content: text,
        },
    );
    running
        .until(
            "the task follows the zone again",
            Duration::from_secs(10),
            |running| running.report("copy.test").is_some(),
        )
        .await;
    primary.set("copy.test", |served| served.silent = true);
    drop(gate);
    running.tries_end(1, Duration::from_secs(10)).await;
    let tried = running.tried("copy.test");
    assert!(
        tried.last_try.is_none(),
        "the old try counts for nothing: {tried:?}"
    );
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    assert!(!running.copy_file("copy.test").exists());
    running.tries_end(2, Duration::from_secs(30)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    primary.set("copy.test", |served| served.silent = false);
    running.tries_end(3, Duration::from_secs(120)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr)
    );
    assert!(disk_follows_book(&running, "copy.test"));
    assert_eq!(
        primary.transfers(),
        vec![RecordType::AXFR, RecordType::AXFR]
    );
}

/// The deletion of the files of a copy holds the lock of the applier and spares a copy that the
/// applier holds: the files of a loaded copy stay. Once a revision takes the zone away, the
/// applier holds no copy, and the files go. Break: a deletion that does not ask the book.
#[tokio::test(start_paused = true)]
async fn the_files_of_a_copy_that_the_applier_holds_stay() {
    let (_primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let zones = running.manager.zones();
    assert_eq!(
        zones.remove_copy_files(&zone_id("copy.test")).unwrap(),
        config::CopyFiles::Held
    );
    assert!(running.copy_file("copy.test").exists());
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    running
        .until(
            "the files of the copy go",
            Duration::from_secs(10),
            |running| !running.copy_file("copy.test").exists(),
        )
        .await;
    assert!(matches!(
        zones.remove_copy_files(&zone_id("copy.test")).unwrap(),
        config::CopyFiles::Removed(_)
    ));
}

/// The files of a copy stay while a change of signed zones is not at its end, and the zone stays in
/// the list of the task, so its next try after that end deletes them. Break: `CopyFiles::NotSettled`
/// taken as done, and the files stay until the next start.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn the_files_of_a_copy_go_after_a_change_of_signed_zones() {
    let (_primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&running.manager, &open, true);
    tokio::time::sleep(super::super::REMOVAL_RETRY * 3).await;
    assert!(running.copy_file("copy.test").exists());
    config::open_change_for_tests(&running.manager, &open, false);
    running
        .until(
            "the files of the copy go",
            super::super::REMOVAL_RETRY * 2,
            |running| !running.copy_file("copy.test").exists(),
        )
        .await;
}

/// A zone that a revision deletes and the next makes again, both before the task looks, left in
/// between: the applier no longer holds its copy. The task deletes its files before its first
/// try, which the primary refuses, and the next try asks for AXFR. Break: a zone whose cell of
/// the deadline the applier no longer holds kept as it was.
#[tokio::test(start_paused = true)]
async fn a_zone_that_leaves_and_comes_back_unseen_takes_no_stale_copy() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    assert!(running.copy_file("copy.test").exists());
    primary.set("copy.test", |served| served.refused = true);
    running.revise(
        "gone",
        Payload::DeleteFile {
            path: meta_path("copy.test"),
        },
    );
    running.revise(
        "again",
        Payload::CreateFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[primary.address], ""),
        },
    );
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(!running.copy_file("copy.test").exists());
    assert!(
        running
            .manager
            .zones()
            .held_copy(&zone_id("copy.test"))
            .is_none()
    );
    primary.set("copy.test", |served| served.refused = false);
    running.tries_end(3, Duration::from_secs(120)).await;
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

/// A copy on the disk that the applier does not hold, as one that a revision between the start
/// and the first read of the task left, goes before the first try. Break: a zone that the task
/// begins to follow with no copy in the applier keeps the files at its id.
#[tokio::test(start_paused = true)]
async fn a_copy_left_at_the_start_goes_before_the_first_try() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            refused: true,
            ..Served::at(10)
        },
    )])
    .await;
    let address = primary.address;
    let running = started_with(
        &[("copy.test", meta("copy.test", &[address], ""))],
        |_, state_root| plant_stale_copy(state_root, address),
    );
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    assert!(!running.copy_file("copy.test").exists());
}

/// A primary that answers IXFR with REFUSED, NOTIMP or FORMERR is asked for AXFR once, and the
/// copy loads by AXFR each time. Break: a code to IXFR that fails the primary.
#[tokio::test(start_paused = true)]
async fn a_code_to_ixfr_asks_for_axfr_once() {
    let (primary, running) = one((300, 60, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let codes = [
        dns_proto::Rcode::REFUSED,
        dns_proto::Rcode::NOTIMP,
        dns_proto::Rcode::FORMERR,
    ];
    for (count, (serial, code)) in (2..).zip((11..).zip(codes)) {
        primary.set("copy.test", |served| {
            served.serial = serial;
            served.ixfr_code = Some(code);
        });
        running.tries_end(count, Duration::from_secs(400)).await;
        let (outcome, transfer, detail, _) = running.last("copy.test");
        assert_eq!(
            (outcome, transfer),
            (CopyOutcome::Loaded, CopyTransferKind::Axfr),
            "{code}: {detail}"
        );
        assert_eq!(running.served("copy.test"), (Some(serial), None), "{code}");
        assert_eq!(
            primary.transfers().last(),
            Some(&RecordType::AXFR),
            "{code}"
        );
    }
    let axfr = primary
        .transfers()
        .into_iter()
        .filter(|qtype| *qtype == RecordType::AXFR)
        .count();
    assert_eq!(axfr, 4);
}

/// The task wakes at the deadline of a copy. A load with EDNS EXPIRE 100, under a refresh of
/// 300, ends at 100: the zone is stopped `expired` before 102 seconds pass, and no other try runs.
/// Break: a sleep that leaves the deadlines out, so the stop waits for the refresh.
#[tokio::test(start_paused = true)]
async fn the_task_wakes_at_the_deadline_of_a_copy() {
    let (primary, running) = one((300, 60, 7200)).await;
    primary.set("copy.test", |served| served.expire = Some(100));
    running.tries_end(1, Duration::from_secs(60)).await;
    let (_, _, _, loaded) = running.last("copy.test");
    let asked = primary.queries();
    running
        .until(
            "the stop at the deadline",
            Duration::from_secs(150),
            |running| running.served("copy.test").1.as_deref() == Some(config::STOP_EXPIRED),
        )
        .await;
    assert!(span(loaded, running.shared.wall.now()) < 102);
    assert_eq!(running.ended(), 1);
    assert_eq!(primary.queries(), asked);
    assert_eq!(running.state("copy.test"), CopyState::Expired);
}

/// A zone that comes due while every place of a try is taken is `due` from that time, while it
/// waits for a place. Four zones of a held primary try at their refresh of 300 seconds and hold
/// every place, and a fifth comes due at 310. Break: a sleep that leaves out every due time while
/// the places are full, so the report shows the fifth `fresh` until a try ends.
#[tokio::test(start_paused = true)]
async fn a_zone_that_comes_due_while_the_places_are_full_shows_due() {
    let apexes = ["a.test", "b.test", "c.test", "d.test"];
    let mut served: Vec<(&str, Served)> = apexes
        .iter()
        .map(|apex| {
            (
                *apex,
                Served {
                    timers: (300, 60, 7200),
                    ..Served::at(10)
                },
            )
        })
        .collect();
    served.push((
        "e.test",
        Served {
            timers: (310, 60, 7200),
            ..Served::at(10)
        },
    ));
    let primary = Primary::new(&served).await;
    let zones: Vec<(&str, String)> = served
        .iter()
        .map(|(apex, _)| (*apex, meta(apex, &[primary.address], "")))
        .collect();
    let running = started(&zones);
    running.tries_end(5, Duration::from_secs(60)).await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    for apex in apexes {
        primary.set(apex, |served| served.serial = 11);
    }
    running
        .until(
            "four tries that hold every place",
            Duration::from_secs(400),
            |running| apexes.iter().all(|apex| running.tried(apex).running),
        )
        .await;
    let due = running.tried("e.test").next_check_at.unwrap();
    running
        .until(
            "the time of the fifth",
            Duration::from_secs(60),
            |running| running.shared.wall.now() >= due + Duration::from_secs(1),
        )
        .await;
    assert!(apexes.iter().all(|apex| running.tried(apex).running));
    let fifth = running.tried("e.test");
    assert!(!fifth.running);
    assert_eq!(fifth.state, CopyState::Due, "{fifth:?}");
    drop(gate);
}
