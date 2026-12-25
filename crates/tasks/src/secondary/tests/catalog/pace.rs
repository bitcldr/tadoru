//! The bounds of a day of the sync of the secondary catalog zones through a started server: the
//! ring of `SYNC_DAY` through a panic and a restart, the window of `NEW_APEXES` across a restart,
//! the budget of the witness, the retry, two catalog zones in one round, a restart inside the
//! gap, a wall clock that moves, a clock gate that does not trust the wall clock, and a publish
//! that takes time. Each test waits for an event with a deadline, and names its planted break.

use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::aname::testing::Kept;

use super::fixture::{Synced, catalog_meta, gate, named, nowhere, syncing};

const X: &str = "x.catalog.test";
const Y: &str = "y.catalog.test";
const MAX: &str = "max_members = 200\n";
const DAY: i64 = 24 * 3600;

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

/// The revision of the newest sync of the ledger.
fn newest(server: &Synced) -> u64 {
    (server
        .syncs()
        .iter()
        .map(|row| row.revision)
        .max()
        .expect("a sync"))
    .value()
}

/// A catalog zone with 120 new names spent in the window and 60 members left, its gap over.
async fn spent_120(server: &Synced, apex: &str, series: &str) {
    let first = server.syncs().len();
    let members = named(series, 120);
    server.load(apex, 1, &members);
    synced(server, first + 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(apex, 2, &members[60..]);
    synced(server, first + 2).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
}

/// Test 5. The daily bound, through a panic and a restart: 143 syncs come, 61 seconds apart. The
/// 144th applies, and the round panics before the pace counts it. The next change waits as
/// `paced` until the first sync plus a day. A restart: the next change waits again. A second
/// before the bound frees, nothing comes; after it, the change syncs. The wait counts `paced`.
/// Breaks: (a) `SYNC_DAY` read as 145; (b) a fence that does not read the rows above what memory
/// counted; (c) a start that fills no ring; (d) `Done::Paced` counts nothing.
#[tokio::test(start_paused = true)]
async fn the_daily_bound_holds_through_a_panic_and_a_restart() {
    let meters = super::meters::Meters::new();
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let one = |serial: u32| match serial % 2 {
        0 => vec![(String::from("a"), String::from("na.partner.example"))],
        _ => vec![(String::from("b"), String::from("nb.partner.example"))],
    };
    for serial in 1..=143 {
        server.load(X, serial, &one(serial));
        synced(&server, usize::try_from(serial).unwrap()).await;
        tokio::time::advance(Duration::from_secs(61)).await;
    }
    let first = server
        .syncs()
        .iter()
        .filter_map(|row| row.at)
        .min()
        .unwrap();
    server
        .hooks()
        .panic_after
        .store(server.submits() + 1, Ordering::SeqCst);
    server.load(X, 144, &one(144));
    synced(&server, 144).await;
    server.settle().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 145, &one(145));
    server
        .until("paced", Duration::from_secs(30), |server| {
            server
                .report(X)
                .is_some_and(|report| report.state == zone::catalog::CatalogState::Paced)
        })
        .await;
    assert_eq!(server.syncs().len(), 144);
    assert!(meters.syncs("paced") >= 1, "the wait counts paced");
    assert_eq!(meters.zones("paced"), Some(1));
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server
        .until("paced after the start", Duration::from_secs(30), |server| {
            server
                .report(X)
                .is_some_and(|report| report.state == zone::catalog::CatalogState::Paced)
        })
        .await;
    server.run_to(first.value() + DAY - 1).await;
    assert_eq!(
        server.syncs().len(),
        144,
        "nothing a second before the bound frees"
    );
    server.run_to(first.value() + DAY + 3).await;
    synced(&server, 145).await;
}

/// Test 6. A primary that adds 300 new names a day: sync 1 adds 100, sync 2 drops 50 and adds 100,
/// sync 3 drops 51 more and lists 100 more, refused for the budget, so the 200 zones of the server
/// hold the members once the window moves. A restart inside the window
/// counts the 200 again from the ledger. A second before the first sync plus a day nothing comes,
/// and after it the window wakes the task and the 100 are made. Breaks: (a) a start that counts
/// nothing; (b) no wake at the move of the window.
#[tokio::test(start_paused = true)]
async fn a_primary_that_adds_300_names_a_day_makes_200() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let (p, q, r) = (named("p", 100), named("q", 100), named("r", 100));
    server.load(X, 1, &p);
    synced(&server, 1).await;
    let first = server.finished(newest(&server));
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &[&p[50..], &q[..]].concat());
    synced(&server, 2).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 3, &[&q[1..], &r[..]].concat());
    synced(&server, 3).await;
    assert_eq!(server.members().len(), 99);
    assert_eq!(server.budget_refused(X), 100);
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server
        .until(
            "the plan after the start",
            Duration::from_secs(120),
            |server| {
                server
                    .report(X)
                    .is_some_and(|report| report.serial.is_some())
            },
        )
        .await;
    assert_eq!(
        server.members().len(),
        99,
        "the window holds after the start"
    );
    assert_eq!(server.budget_refused(X), 100);
    server.run_to(first + DAY - 1).await;
    assert_eq!(
        server.members().len(),
        99,
        "nothing a second before the window moves"
    );
    server.run_to(first + DAY + 3).await;
    server
        .until("the 100 made", Duration::from_secs(600), |server| {
            server.members().len() == 199
        })
        .await;
}

/// Test 7. A witness with 10,001 free rows takes one new name, and refuses the next: the members
/// stay unloaded, so the seeded rows stay. A later serial lists a third new name and changes no
/// member: the report holds two refusals. The window holds the first sync, but the witness limits
/// the plans, so no line says that `NEW_APEXES` holds X. Breaks: the report takes the refusals of a
/// plan with a change alone; a refusal of the witness logged as a bound of the window.
#[tokio::test(start_paused = true)]
async fn a_witness_near_its_bound_takes_one_new_name() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let members = named("w", 3);
    // The cache of the rows changes with each change of the rows, so each plan seeds it again.
    *server.hooks().each_plan.lock().unwrap() = Some(std::sync::Arc::new(|manager| {
        config::seed_witness_rows_for_tests(manager, 89_999);
    }));
    server.load(X, 1, &members[..2]);
    synced(&server, 1).await;
    assert_eq!(server.members().len(), 1);
    assert_eq!(server.budget_refused(X), 1);
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    server.load(X, 2, &members);
    server
        .until("two refusals", Duration::from_secs(30), |server| {
            server.budget_refused(X) == 2
        })
        .await;
    assert_eq!(server.syncs().len(), 1, "a plan with no change");
    let text = kept.text();
    assert!(!text.contains("NEW_APEXES"), "{text}");
}

/// Test 13. The retry of a failed sync: a check refuses the next two syncs. Attempt 1 fails at
/// once, attempt 2 after 60 seconds, and attempt 3 applies 120 seconds after that. Breaks: (a) no
/// doubling of the wait; (b) no wait.
#[tokio::test(start_paused = true)]
async fn a_failed_sync_is_tried_again_after_60_seconds_then_twice_as_long() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 2);
    server.load(X, 1, &named("t", 1));
    server
        .until("attempt 1", Duration::from_secs(30), |server| {
            server.submits() == 1
        })
        .await;
    let failed = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(58)).await;
    server.settle().await;
    assert_eq!(server.submits(), 1, "the wait of 60 seconds");
    server
        .until("attempt 2", Duration::from_secs(10), |server| {
            server.submits() == 2
        })
        .await;
    assert!(tokio::time::Instant::now() >= failed + Duration::from_secs(59));
    let second = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(117)).await;
    server.settle().await;
    assert_eq!(server.submits(), 2, "the wait of 120 seconds");
    synced(&server, 1).await;
    assert!(tokio::time::Instant::now() >= second + Duration::from_secs(118));
    assert_eq!(
        server.report(X).unwrap().state,
        zone::catalog::CatalogState::Valid
    );
}

/// Test 13, the restart. Attempt 1 of a sync is refused, and the server restarts with the same
/// base, copy and plan: the new attempt 1 answers `AlreadyFailed`, and attempt 2 applies at once.
/// Break: `AlreadyFailed` takes the wait of a failure.
#[tokio::test(start_paused = true)]
async fn a_spent_try_moves_to_the_next_number_at_once() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 1);
    server.load(X, 1, &named("k", 1));
    server
        .until("attempt 1", Duration::from_secs(30), |server| {
            server.submits() == 1
        })
        .await;
    server.settle().await;
    let server = server.restarted(Duration::from_secs(5), gate(true)).await;
    let started = tokio::time::Instant::now();
    synced(&server, 1).await;
    assert!(tokio::time::Instant::now() < started + Duration::from_secs(5));
    assert_eq!(server.hooks().repeats.load(Ordering::SeqCst), 1);
}

/// Test 15. Two catalog zones in one round: 120 new names are in the window. X lists 50 more new
/// names, and Y lists 49 others and one that X lists too, in one turn. X makes 50, and the window
/// leaves Y 30: Y makes 30, refuses 19 for the budget and one as a clash. Break: each submit
/// takes the count of the start of the round.
#[tokio::test(start_paused = true)]
async fn two_catalogs_in_one_round_share_the_window() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        true,
    );
    server.settle().await;
    spent_120(&server, X, "x").await;
    let kept = named("x", 120)[60..].to_vec();
    let more = named("xn", 50);
    let mut theirs = named("yn", 49);
    theirs.push((String::from("shared"), more[0].1.clone()));
    let rounds = server.rounds();
    server.load(X, 3, &[&kept[..], &more[..]].concat());
    server.load(Y, 1, &theirs);
    server
        .until("the round of both", Duration::from_secs(30), |server| {
            server.rounds() > rounds && server.syncs().len() >= 4
        })
        .await;
    server.settle().await;
    let members = server.members();
    assert_eq!(
        members.iter().filter(|name| name.contains(".xn.")).count(),
        50
    );
    assert_eq!(
        members.iter().filter(|name| name.contains(".yn.")).count(),
        30
    );
    assert_eq!(server.budget_refused(Y), 19);
    let clashes = server
        .report(Y)
        .unwrap()
        .refused
        .iter()
        .filter(|refused| matches!(refused.reason(), zone::catalog::Reason::Clash { .. }))
        .count();
    assert_eq!(clashes, 1);
}

/// Test 18. A restart 10 seconds after a sync: no revision comes before the sync plus 60 seconds,
/// and one comes by plus 62. Break: a start that sets no gap.
#[tokio::test(start_paused = true)]
async fn a_restart_inside_the_gap_keeps_the_gap() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let members = named("h", 2);
    server.load(X, 1, &members[..1]);
    synced(&server, 1).await;
    let finished = server.finished(newest(&server));
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server.settle().await;
    server.load(X, 2, &members);
    server.settle().await;
    server.run_to(finished + 59).await;
    assert_eq!(server.syncs().len(), 1, "no sync inside the gap");
    server.run_to(finished + 62).await;
    synced(&server, 2).await;
}

/// Test 19. A wall clock that jumps while the task runs moves no bound: 120 new names are in the
/// window, the wall clock jumps 25 hours ahead, and Y, which lists 100 new names, makes 80. Break:
/// the window counts by the wall clock.
#[tokio::test(start_paused = true)]
async fn a_wall_clock_that_jumps_moves_no_bound() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        true,
    );
    server.settle().await;
    spent_120(&server, X, "x").await;
    server.shift(25 * 3600);
    server.settle().await;
    server.load(Y, 1, &named("yj", 100));
    synced(&server, 3).await;
    server.settle().await;
    assert_eq!(
        server
            .members()
            .iter()
            .filter(|name| name.contains(".yj."))
            .count(),
        80
    );
}

/// The start of a server whose clock gate does not trust the wall clock: both budgets of the day
/// are spent, and the wall clock reads 25 hours ahead, so the ledger alone would say that they
/// are free. Nothing syncs, a change with a removal included, until the gate trusts the clock.
/// Then the ledger read fills the pace, and the change syncs. Break: the wall clock trusted at
/// once.
#[tokio::test(start_paused = true)]
async fn a_start_waits_for_the_clock_gate() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let (p, q) = (named("p", 100), named("q", 100));
    server.load(X, 1, &p);
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &[&p[50..], &q[..]].concat());
    synced(&server, 2).await;
    let waiting = gate(false);
    let server = server
        .restarted(
            Duration::from_secs(25 * 3600),
            std::sync::Arc::clone(&waiting),
        )
        .await;
    server.settle().await;
    let mut changed = [&p[51..], &q[..]].concat();
    changed.push((String::from("new"), String::from("new.partner.example")));
    server.load(X, 3, &changed);
    server
        .until("paced by the clock", Duration::from_secs(300), |server| {
            server.report(X).is_some_and(|report| {
                report.state == zone::catalog::CatalogState::Paced
                    && report.serial.is_some_and(|serial| serial.value() == 3)
            })
        })
        .await;
    tokio::time::advance(Duration::from_secs(300)).await;
    server.settle().await;
    assert_eq!(server.submits(), 0, "nothing while the gate waits");
    waiting.witness();
    synced(&server, 3).await;
}

/// The row of a sync whose publish took ten seconds is stamped after the publish, so a start
/// counts its new names until a day after the publish, not after the submit. Break: the row
/// stamped under the lock.
#[tokio::test(start_paused = true)]
async fn a_slow_publish_holds_the_window_from_its_end() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let (p, q) = (named("p", 100), named("q", 100));
    let submitted = server.wall();
    server.delay.store(true, Ordering::SeqCst);
    server.load(X, 1, &p);
    synced(&server, 1).await;
    let finished = server.finished(newest(&server));
    assert!(finished >= submitted + 10, "the publish took ten seconds");
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &[&p[50..], &q[..]].concat());
    synced(&server, 2).await;
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server.settle().await;
    let mut more = [&p[50..], &q[..]].concat();
    more.push((String::from("late"), String::from("late.partner.example")));
    server.load(X, 3, &more);
    server.settle().await;
    server.run_to(finished + DAY - 5).await;
    assert!(
        !server.members().contains("late.partner.example."),
        "the window holds from the publish"
    );
    server.run_to(finished + DAY + 3).await;
    server
        .until("the late name", Duration::from_secs(600), |server| {
            server.members().contains("late.partner.example.")
        })
        .await;
}

/// A start whose clock gate does not trust the wall clock reports each catalog zone with a copy as
/// paced, with no refusal. X loads five new names alone: while every bound counts as spent, its
/// plan refuses nothing that the report or the log shows, and nothing syncs. Break: the plan of a
/// pace that is not known reported with the refusals of its spent window.
#[tokio::test(start_paused = true)]
async fn an_unread_pace_reports_paced_with_no_refusal() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], false);
    server.settle().await;
    server.load(X, 1, &named("u", 5));
    server
        .until("paced by the clock", Duration::from_secs(30), |server| {
            server.report(X).is_some_and(|report| {
                report.state == zone::catalog::CatalogState::Paced
                    && report.serial.is_some_and(|serial| serial.value() == 1)
            })
        })
        .await;
    tokio::time::advance(Duration::from_secs(30)).await;
    server.settle().await;
    let report = server.report(X).expect("a report");
    assert_eq!(report.state, zone::catalog::CatalogState::Paced);
    assert!(
        report.refused.is_empty() && report.refused_more == 0,
        "{report:?}"
    );
    assert_eq!(server.submits(), 0);
    let text = kept.text();
    assert!(
        !text.contains("a catalog zone lists zones that this server refuses"),
        "{text}"
    );
}

/// A change of signed zones that opens between the plan and the submit of a round: the sync fails
/// and is not of unknown outcome, so it spends no name of the window, and its zone waits for the
/// first retry. No submit comes before that minute, and the pace is not fenced: another catalog
/// zone syncs once the change ends, before the retry. Then the retry applies. Break: an error of
/// unknown outcome in the round.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_round_waits_for_a_change_of_signed_zones() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        true,
    );
    server.settle().await;
    let open = config::CommandId::new("signs").unwrap();
    let name = open.clone();
    *server.hooks().between.lock().unwrap() = Some(Box::new(move |manager| {
        config::open_change_for_tests(manager, &name, true);
    }));
    let submits = server.submits();
    server.load(X, 1, &named("w", 2));
    server
        .until("the failed sync", Duration::from_secs(30), |server| {
            server
                .report(X)
                .is_some_and(|report| report.last_sync.is_some())
        })
        .await;
    let failed = tokio::time::Instant::now();
    let outcome = |server: &Synced| {
        let report = server.report(X).expect("a report");
        report.last_sync.map(|last| last.outcome)
    };
    assert_eq!(outcome(&server), Some(zone::catalog::SyncOutcome::Failed));
    tokio::time::advance(Duration::from_secs(50)).await;
    server.settle().await;
    assert_eq!(server.submits(), submits + 1, "no try before the retry");
    config::open_change_for_tests(&server.running.manager, &open, false);
    server.load(Y, 1, &named("y", 1));
    synced(&server, 1).await;
    assert!(tokio::time::Instant::now() < failed + Duration::from_secs(58));
    synced(&server, 2).await;
    assert_eq!(outcome(&server), Some(zone::catalog::SyncOutcome::Applied));
    assert_eq!(server.members().len(), 3);
}
