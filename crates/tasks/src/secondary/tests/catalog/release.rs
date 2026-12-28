//! The release of a plan of a secondary catalog zone that waits for the operator, through the
//! task: it skips the gap and the wait of a failed sync, counts at once in the pace of its round,
//! holds to the bound of the day, shows its outcome in the report before it answers, answers with
//! no catalog zone, and answers once on every path. Each test waits for an event with a deadline,
//! and names its planted break.

use std::sync::atomic::Ordering;
use std::time::Duration;
use tadoru_core::UnixSeconds;

use config::CatalogReleased;

use crate::aname::testing::Kept;

use super::fixture::{Synced, catalog_meta, named, nowhere, syncing};

const X: &str = "x.catalog.test";
const Y: &str = "y.catalog.test";
const MAX: &str = "max_members = 200\n";

/// Wait until the ledger holds `count` syncs.
async fn synced(server: &Synced, count: usize) {
    server
        .until(
            &format!("{count} syncs"),
            Duration::from_secs(600),
            |server| server.syncs().len() >= count,
        )
        .await;
}

/// The members of `series`.
fn of(server: &Synced, series: &str) -> usize {
    let mark = format!(".{series}.");
    server
        .members()
        .iter()
        .filter(|name| name.contains(&mark))
        .count()
}

/// Two catalog zones, X with four members, synced, and their gaps running.
async fn four() -> (Synced, Vec<(String, String)>) {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        true,
    );
    server.settle().await;
    let members = named("f", 4);
    server.load(X, 1, &members);
    synced(&server, 1).await;
    (server, members)
}

/// Test 8. A release skips `SYNC_GAP`: X syncs, and five seconds later drops three of its four
/// members, so the plan waits. A release of the digest that a plan read by hand gives syncs at
/// the next round, within the floor of a round and the steps of the wait. The control: a change of Y that does not wait syncs only past its gap. Break: a
/// release waits for the gap.
#[tokio::test(start_paused = true)]
async fn a_release_skips_the_gap() {
    let (server, members) = four().await;
    server.load(Y, 1, &named("g", 1));
    synced(&server, 2).await;
    let synced_at = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(5)).await;
    server.load(X, 2, &members[..1]);
    server.load(Y, 2, &named("g", 2));
    server.settle().await;
    let digest = server.held_digest(X);
    let asked = tokio::time::Instant::now();
    let answer = server.release(X, digest, Duration::from_secs(3)).await;
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    assert!(tokio::time::Instant::now() <= asked + Duration::from_secs(3));
    assert_eq!(of(&server, "f"), 1);
    assert_eq!(of(&server, "g"), 1, "the change of Y waits for its gap");
    synced(&server, 4).await;
    assert!(tokio::time::Instant::now() >= synced_at + Duration::from_secs(59));
    assert_eq!(of(&server, "g"), 2);
}

/// A release changes the members on the word of the person who asks: it takes the right to delete each
/// zone that goes. A refused one changes nothing and spends no try, and the release of the same digest
/// applies after it. Break: release on the word of the server, or count the refused try.
#[tokio::test(start_paused = true)]
async fn a_release_takes_the_rights_of_its_person() {
    use tadoru_core::rights::{Level, Rights, Section, Touched, Word};
    let word = |level| config::Authority::Account {
        rights: Rights::on_section(Section::Zones, level).unwrap(),
        word: Word::Role,
        read: std::time::Instant::now(),
    };
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let count = server.syncs().len();
    for _ in 0..2 {
        let sent = server.send_release_on(word(Level::Modify), X, digest);
        let answer = server.released(sent, Duration::from_secs(3)).await;
        let CatalogReleased::NotAllowed(Touched::Zone(apex, Level::Delete)) = &answer else {
            panic!("{answer:?}");
        };
        assert!(apex.to_string().contains(".f."), "{apex}");
        assert_eq!((of(&server, "f"), server.syncs().len()), (4, count));
    }
    // A release that waited too long for its turn changes nothing and spends no try either.
    let config::Authority::Account {
        rights,
        word: shown,
        read,
    } = word(Level::Delete)
    else {
        unreachable!()
    };
    let read = read.checked_sub(config::RIGHTS_LAST).unwrap();
    let old = config::Authority::Account {
        rights,
        word: shown,
        read,
    };
    for _ in 0..2 {
        let sent = server.send_release_on(old.clone(), X, digest);
        let answer = server.released(sent, Duration::from_secs(3)).await;
        assert!(matches!(answer, CatalogReleased::TooLate), "{answer:?}");
        assert_eq!((of(&server, "f"), server.syncs().len()), (4, count));
    }
    let sent = server.send_release_on(word(Level::Delete), X, digest);
    let answer = server.released(sent, Duration::from_secs(3)).await;
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    assert_eq!(of(&server, "f"), 1);
}

/// Test 20. A release, then a load of its catalog zone in the same round: the round makes one
/// revision, and the change of the load syncs at the end of the gap that the release started.
/// Break: a release counted at the end of its round alone, and its catalog zone planned as any
/// other in the round.
#[tokio::test(start_paused = true)]
async fn a_load_after_a_release_waits_for_the_gap_of_the_release() {
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let loader = server.loader(X, 3, [&members[..1], &named("after", 1)[..]].concat());
    let once = std::sync::Mutex::new(Some(loader));
    // The load comes in the round of the release, after its submit: a round before it plans with
    // no load.
    let (shared, submits) = (
        std::sync::Arc::clone(&server.running.shared),
        server.submits(),
    );
    *server.hooks().each_plan.lock().unwrap() = Some(std::sync::Arc::new(move |_| {
        if shared.hooks.catalog.submits.load(Ordering::SeqCst) == submits {
            return;
        }
        if let Some(load) = once.lock().unwrap().take() {
            load();
        }
    }));
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    let released = tokio::time::Instant::now();
    server.settle().await;
    assert_eq!(server.syncs().len(), 2, "one revision in the round");
    tokio::time::advance(Duration::from_secs(55)).await;
    server.settle().await;
    assert_eq!(server.syncs().len(), 2, "the gap of the release");
    synced(&server, 3).await;
    assert!(tokio::time::Instant::now() >= released + Duration::from_secs(55));
    assert_eq!(of(&server, "after"), 1);
}

/// Test 21. A release that spends the window: 120 new names stand in the window, and a release of
/// X adds 80. Y, in the same round, refuses its 10 new names for the budget. Break: a release
/// counted at the end of its round alone.
#[tokio::test(start_paused = true)]
async fn a_release_spends_the_window_before_the_next_catalog() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        true,
    );
    server.settle().await;
    let members = named("x", 120);
    server.load(X, 1, &members);
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[60..]);
    synced(&server, 2).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    server.load(X, 3, &[&members[100..], &named("xr", 80)[..]].concat());
    server.settle().await;
    let digest = server.held_digest(X);
    let rounds = server.hooks().rounds_started.load(Ordering::SeqCst);
    let answered = server.send_release(X, digest);
    server.load(Y, 1, &named("yr", 10));
    server
        .until("the round of both", Duration::from_secs(30), |server| {
            server.hooks().rounds_started.load(Ordering::SeqCst) > rounds
                && server.syncs().len() >= 3
        })
        .await;
    server.settle().await;
    let answer = answered.await.unwrap();
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    assert_eq!(of(&server, "xr"), 80);
    assert_eq!(of(&server, "yr"), 0);
    assert_eq!(server.budget_refused(Y), 10);
}

/// Test 22. A release during the wait of a failed sync: the sync of a change of X is refused twice,
/// so it waits 120 seconds, and a release of a plan that waits, 65 seconds later, past the gap,
/// syncs at once. Break: a release waits for
/// the wait of a failed sync.
#[tokio::test(start_paused = true)]
async fn a_release_skips_the_wait_of_a_failed_sync() {
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 2);
    let submits = server.submits();
    server.load(X, 2, &[&members[..], &named("r", 1)[..]].concat());
    // The second refusal starts a wait of 120 seconds, which outlasts the gap of 60 seconds.
    server
        .until("two refused syncs", Duration::from_secs(120), |server| {
            server.submits() >= submits + 2
        })
        .await;
    tokio::time::advance(Duration::from_secs(65)).await;
    server.load(X, 3, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    assert_eq!(of(&server, "f"), 1);
}

/// Test 23. A release at the bound of the day: X holds four members and syncs 144 times, each a
/// change of one member. Its next plan drops three of them, so it waits, and a release answers
/// `paced` with the moment the ring frees, and writes no revision. Break: a release that skips
/// `SYNC_DAY`.
#[tokio::test(start_paused = true)]
async fn a_release_holds_to_the_bound_of_the_day() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let base = named("d", 3);
    let one = |serial: u32| {
        let extra = match serial % 2 {
            0 => (String::from("a"), String::from("na.partner.example")),
            _ => (String::from("b"), String::from("nb.partner.example")),
        };
        [&base[..], &[extra][..]].concat()
    };
    for serial in 1..=144 {
        server.load(X, serial, &one(serial));
        synced(&server, usize::try_from(serial).unwrap()).await;
        tokio::time::advance(Duration::from_secs(61)).await;
    }
    server.load(X, 145, &base[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(
        matches!(answer, CatalogReleased::Paced { .. }),
        "{answer:?}"
    );
    server.settle().await;
    assert_eq!(server.syncs().len(), 144);
}

/// Test 24. Every release gets an answer: a full queue answers `Busy`, a round that panics after
/// the submit of a release answers `Unknown`, and the end of the task answers each release that
/// waits with `Failed`. Break: no guard on a release that waits.
#[tokio::test(start_paused = true)]
async fn every_release_gets_an_answer() {
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);

    // A round held at its first plan, while 17 releases come.
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(Some(held));
    let entered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inside = std::sync::Arc::clone(&entered);
    *server.hooks().each_plan.lock().unwrap() = Some(std::sync::Arc::new(move |_| {
        let Some(held) = held.lock().unwrap().take() else {
            return;
        };
        inside.store(true, Ordering::SeqCst);
        // A bound of real time, so a test that fails before it lets the round go.
        let _ = held.recv_timeout(Duration::from_secs(120));
    }));
    server.load(X, 3, &members[..1]);
    // The held round is on a blocking thread, and no sleep on the paused clock ends beside it. So this
    // moves the clock by hand, and only until a round started.
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while !entered.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < end, "no round is held");
        let hooks = server.hooks();
        if hooks.rounds_started.load(Ordering::SeqCst) == hooks.rounds_joined.load(Ordering::SeqCst)
        {
            tokio::time::advance(Duration::from_millis(250)).await;
        }
        tokio::task::yield_now().await;
    }
    let mut answers: Vec<_> = (0..17).map(|_| server.send_release(X, digest)).collect();
    // The held round runs on a blocking thread, which holds the paused clock still, so the wait
    // for the answer of the last release yields in real time.
    let mut busy = answers.pop().unwrap();
    let end = std::time::Instant::now() + Duration::from_secs(60);
    let answer = loop {
        if let Ok(answer) = busy.try_recv() {
            break answer;
        }
        assert!(
            std::time::Instant::now() < end,
            "the full queue answers at once"
        );
        tokio::task::yield_now().await;
    };
    assert_eq!(answer, CatalogReleased::Busy);
    // The hook takes it, so the round was held while the releases came.
    hold.send(()).unwrap();

    // The first release syncs, and the round panics after its submit returns.
    server
        .hooks()
        .panic_after
        .store(server.submits() + 1, Ordering::SeqCst);
    let first = answers.remove(0);
    let answer = tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answer, CatalogReleased::Unknown);

    // The end of the task answers the releases that wait.
    let Synced { running, .. } = server;
    drop(running);
    for answer in answers {
        let answer = tokio::time::timeout(Duration::from_secs(30), answer)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                answer,
                CatalogReleased::Failed(_) | CatalogReleased::NotHeld
            ),
            "{answer:?}"
        );
    }
}

/// A release shows its outcome in the report before it answers. X drops three of its four
/// members, so the plan waits. A release whose sync a check refuses answers `Unknown`, and the
/// report says failed, with a last sync whose outcome is not known. A second release applies: the
/// report says valid, holds no plan, and its last sync is applied at the revision of the answer.
/// A later plan of X that changes nothing keeps that last sync. Breaks: the report of a release
/// left to the next plan of its catalog zone; a plan that changes nothing over an applied sync.
#[tokio::test(start_paused = true)]
async fn a_release_shows_its_outcome_in_the_report_before_it_answers() {
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 1);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(matches!(answer, CatalogReleased::Unknown), "{answer:?}");
    let report = server.report(X).expect("a report");
    assert_eq!(report.state, zone::catalog::CatalogState::Failed);
    let outcome = report.last_sync.as_ref().map(|last| last.outcome);
    assert_eq!(outcome, Some(zone::catalog::SyncOutcome::Unknown));
    let answer = server.release(X, digest, Duration::from_secs(30)).await;
    let CatalogReleased::Synced(synced) = answer else {
        panic!("the second release applies: {answer:?}");
    };
    let report = server.report(X).expect("a report");
    assert_eq!(report.state, zone::catalog::CatalogState::Valid);
    assert_eq!(report.held, None);
    assert_eq!(report.serial.map(|serial| serial.value()), Some(2));
    let last = report.last_sync.expect("a last sync");
    assert_eq!(last.outcome, zone::catalog::SyncOutcome::Applied);
    assert_eq!(last.revision, synced.revision);
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    let rounds = server.rounds();
    server.load(X, 3, &members[..1]);
    server
        .until("the plan of serial 3", Duration::from_secs(30), |server| {
            server.rounds() > rounds
        })
        .await;
    server.settle().await;
    let last = server.report(X).and_then(|report| report.last_sync);
    assert_eq!(
        last.map(|last| (last.outcome, last.revision)),
        Some((zone::catalog::SyncOutcome::Applied, synced.revision)),
        "a plan that changes nothing is no sync"
    );
}

/// A release answers with no catalog zone. X lists no member, and a revision deletes it, the last
/// catalog zone of the server. A release of X then answers `NotCatalog` at once, and so does a
/// restart with no catalog zone at all. Break: a round that needs a catalog zone to run.
#[tokio::test(start_paused = true)]
async fn a_release_with_no_catalog_zone_answers_at_once() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    server.load(X, 1, &[]);
    server.settle().await;
    let read = server
        .running
        .manager
        .zones()
        .catalog_plan(
            &super::super::zone_id(X),
            0,
            UnixSeconds::new(server.wall()),
        )
        .unwrap();
    let config::PlanRead::Planned { plan, .. } = read else {
        panic!("no plan: {read:?}");
    };
    let digest = match *plan {
        zone::catalog::CatalogPlan::Ready(planned) => *planned.digest(),
        other => panic!("a plan that is not ready: {other:?}"),
    };
    let followed = server.running.shared.hooks.follows.load(Ordering::SeqCst);
    server.running.revise(
        "gone",
        config::Payload::DeleteFile {
            path: super::super::meta_path(X),
        },
    );
    server
        .until(
            "the follow of the delete",
            Duration::from_secs(60),
            |server| server.running.shared.hooks.follows.load(Ordering::SeqCst) > followed,
        )
        .await;
    server.settle().await;
    let answer = server.release(X, digest, Duration::from_secs(3)).await;
    assert!(matches!(answer, CatalogReleased::NotCatalog), "{answer:?}");
    let server = server
        .restarted(Duration::from_secs(10), super::fixture::gate(true))
        .await;
    let answer = server.release(X, digest, Duration::from_secs(3)).await;
    assert!(matches!(answer, CatalogReleased::NotCatalog), "{answer:?}");
}

/// A release that meets a pace that is not known answers `paced` with no moment. X syncs four
/// members, and the server restarts with a clock gate that waits. X drops three of them, so the
/// plan waits, and a release of it names no moment that the bound frees, because none is known.
/// Break: the moment of now given as the moment that the bound frees.
#[tokio::test(start_paused = true)]
async fn a_release_before_the_gate_trusts_the_clock_names_no_moment() {
    let (server, members) = four().await;
    let server = server
        .restarted(Duration::from_secs(10), super::fixture::gate(false))
        .await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(
        matches!(answer, CatalogReleased::Paced { frees_at: None }),
        "{answer:?}"
    );
    assert_eq!(server.submits(), 0);
}

/// A release whose result is not certain reports the plans after it with the count of the window
/// before its charge. X drops three of its four members, so the plan waits, and a check refuses
/// its release. In the same round, after that submit, Y loads five new names: its plan, which waits
/// for the fence, refuses none for the budget, and no line says that `NEW_APEXES` holds Y. Break:
/// the plans after the release read the count with its charge.
#[tokio::test(start_paused = true)]
async fn an_uncertain_release_reports_the_next_catalog_with_the_count_before_its_charge() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let loader = server.loader(Y, 1, named("v", 5));
    let once = std::sync::Mutex::new(Some(loader));
    let (shared, submits) = (
        std::sync::Arc::clone(&server.running.shared),
        server.submits(),
    );
    *server.hooks().each_plan.lock().unwrap() = Some(std::sync::Arc::new(move |_| {
        if shared.hooks.catalog.submits.load(Ordering::SeqCst) == submits {
            return;
        }
        if let Some(load) = once.lock().unwrap().take() {
            load();
        }
    }));
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 1);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(matches!(answer, CatalogReleased::Unknown), "{answer:?}");
    let serial = server.report(Y).and_then(|report| report.serial);
    assert_eq!(
        serial.map(|serial| serial.value()),
        Some(1),
        "Y planned in the round"
    );
    assert_eq!(server.budget_refused(Y), 0, "{:?}", server.report(Y));
    let text = kept.text();
    assert!(!text.contains("NEW_APEXES"), "{text}");
}

/// A release that meets a change of signed zones answers `Failed` with the words of the change, and
/// not `Unknown`: the pace is not fenced, and the same release applies after the end of the change.
/// Break: an error of unknown outcome in the release.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_release_waits_for_a_change_of_signed_zones() {
    let (server, members) = four().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &members[..1]);
    server.settle().await;
    let digest = server.held_digest(X);
    let open = config::CommandId::new("signs").unwrap();
    config::open_change_for_tests(&server.running.manager, &open, true);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    let CatalogReleased::Failed(words) = &answer else {
        panic!("the release did not wait: {answer:?}");
    };
    assert!(words.contains("signs"), "{words}");
    let report = server.report(X).expect("a report");
    let outcome = report.last_sync.as_ref().map(|last| last.outcome);
    assert_eq!(outcome, Some(zone::catalog::SyncOutcome::Failed));
    assert_eq!(server.syncs().len(), 1);
    config::open_change_for_tests(&server.running.manager, &open, false);
    let answer = server.release(X, digest, Duration::from_secs(5)).await;
    assert!(matches!(answer, CatalogReleased::Synced(_)), "{answer:?}");
    assert_eq!(of(&server, "f"), 1);
}
