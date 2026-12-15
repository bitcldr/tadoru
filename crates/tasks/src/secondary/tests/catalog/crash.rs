//! The results of a submit that are not certain, through a started server: a round that panics
//! inside its blocking work, a fence after a wall clock that jumped, a write of `activated` that
//! fails after the publish, then a later revision and a restart, and a read of the ledger that
//! fails. Each test waits for an event with a deadline, and names its planted break.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fixture::{Synced, catalog_meta, gate, named, nowhere, syncing};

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

/// Two catalog zones, X with 120 new names spent in the window and 60 members left, its gap over.
async fn spent_x() -> Synced {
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
    server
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

/// Test 16. A round panics inside its blocking work, after a submit of X that added 60 new names
/// returned and before the pace counted it. The next round reads the ledger above what memory
/// counted first, so Y, which lists 60 new names, makes 20. Breaks: (a) an end of `on_manager`
/// with no answer taken as a round that ended well; (b) a fence that drops what memory holds.
#[tokio::test(start_paused = true)]
async fn a_round_that_panics_after_a_sync_counts_it_from_the_ledger() {
    let server = spent_x().await;
    let kept = named("x", 120)[60..].to_vec();
    server
        .hooks()
        .panic_after
        .store(server.submits() + 1, Ordering::SeqCst);
    server.load(X, 3, &[&kept[..], &named("xp", 60)[..]].concat());
    synced(&server, 3).await;
    server.settle().await;
    server.load(Y, 1, &named("yp", 60));
    server
        .until("the sync of Y", Duration::from_secs(120), |server| {
            server.syncs().len() >= 4
        })
        .await;
    assert_eq!(of(&server, "yp"), 20);
}

/// Test 16, the fence after a wall clock that jumped. The wall clock jumps 25 hours ahead, and a
/// refused sync of Y fences the pace. The read of the fence keeps the entries that memory holds,
/// which the monotonic clock still counts, so Y, which lists 120 new names, makes 80 after its
/// wait. Break: a fence that drops the entries of memory and counts the ledger alone.
#[tokio::test(start_paused = true)]
async fn a_fence_keeps_what_memory_counted_after_the_wall_clock_jumped() {
    let server = spent_x().await;
    server.shift(25 * 3600);
    config::refuse_catalog_syncs_for_tests(&server.running.manager, 1);
    server.load(Y, 1, &named("yf", 120));
    server
        .until("the refused sync", Duration::from_secs(30), |server| {
            server.submits() >= 3
        })
        .await;
    synced(&server, 3).await;
    assert_eq!(of(&server, "yf"), 80);
}

/// Test 17. The write of `activated` of a sync of X that adds 60 new names fails after its
/// publish, so its row stays `staged`. Y, with 60 new names, takes no submit in that round. The
/// next round reads the staged row, within about a second, so Y makes 20. The report of Y in the
/// round of the failed write holds no refusal of the budget: its plan read the count before the
/// charge. Then Y is a later revision, and a restart writes the row of X off as overtaken: it
/// still counts, so a new name of Y after the restart is refused. Breaks: (a) the error taken as a
/// failure with no fence; (b) a reader that counts activated rows alone; (c) an overtaken row not
/// counted at a start; (d) the plans after a charge read the count with the charge.
#[tokio::test(start_paused = true)]
async fn a_sync_whose_activation_fails_counts_until_the_ledger_says() {
    let server = spent_x().await;
    let kept = named("x", 120)[60..].to_vec();
    config::fail_next_activation_for_tests(&server.running.manager);
    let submits = server.submits();
    server.load(X, 3, &[&kept[..], &named("xa", 60)[..]].concat());
    server.load(Y, 1, &named("ya", 60));
    server
        .until("the failed write", Duration::from_secs(30), |server| {
            server.submits() > submits
        })
        .await;
    let failed = tokio::time::Instant::now();
    server.settle().await;
    assert_eq!(
        server.budget_refused(Y),
        0,
        "the plan of Y in the fenced round reads the count before the charge"
    );
    synced(&server, 4).await;
    assert!(
        tokio::time::Instant::now() < failed + Duration::from_secs(5),
        "the fence reads the ledger at the next round"
    );
    assert_eq!(of(&server, "ya"), 20);
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server.settle().await;
    let mut more = named("ya", 60);
    more.push((String::from("after"), String::from("after.partner.example")));
    server.load(Y, 2, &more);
    server
        .until("the plan of Y", Duration::from_secs(600), |server| {
            server
                .report(Y)
                .is_some_and(|report| report.serial.is_some_and(|serial| serial.value() == 2))
        })
        .await;
    assert!(
        !server.members().contains("after.partner.example."),
        "the window is full after the start"
    );
}

/// A read of the ledger that fails waits for its retry: the write of `activated` of a sync of X
/// fails, which fences the pace, and each read of the ledger fails for three minutes. The task
/// runs at most one round in each `REMOVAL_RETRY` of 60 seconds. Then the reads work, and Y syncs.
/// Break: a fence asks for the next round after the floor alone while its read fails.
#[tokio::test(start_paused = true)]
async fn a_ledger_read_that_fails_waits_for_its_retry() {
    let server = spent_x().await;
    let kept = named("x", 120)[60..].to_vec();
    config::fail_catalog_reads_for_tests(&server.running.manager, 1_000);
    config::fail_next_activation_for_tests(&server.running.manager);
    let submits = server.submits();
    server.load(X, 3, &[&kept[..], &named("xr", 60)[..]].concat());
    server
        .until("the failed write", Duration::from_secs(30), |server| {
            server.submits() > submits
        })
        .await;
    server.settle().await;
    // A round whose read fails ends early, so the rounds that start count it.
    let started = || server.hooks().rounds_started.load(Ordering::SeqCst);
    let rounds = started();
    for _ in 0..36 {
        tokio::time::advance(Duration::from_secs(5)).await;
        server.settle().await;
    }
    let more = started() - rounds;
    assert!(more <= 4, "{more} rounds in three minutes of failed reads");
    config::fail_catalog_reads_for_tests(&server.running.manager, 0);
    server.load(Y, 1, &named("yr", 10));
    synced(&server, 4).await;
}

/// A read of the ledger that fails at a start waits for its retry once the clock gate trusts the
/// wall clock. The server starts with a gate that waits, every read of the ledger fails, and then
/// the gate trusts the wall clock: the task runs at most one round in each `REMOVAL_RETRY` of 60
/// seconds, not one each time it would ask the gate. Then the reads work, and Y syncs. Break: the
/// poll of the gate after the gate trusts the wall clock.
#[tokio::test(start_paused = true)]
async fn a_failed_read_at_a_start_waits_for_its_retry() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), MAX)),
            (Y, catalog_meta(Y, nowhere(), MAX)),
        ],
        false,
    );
    server.settle().await;
    config::fail_catalog_reads_for_tests(&server.running.manager, 1_000);
    server.sync.1.witness();
    let started = || server.hooks().rounds_started.load(Ordering::SeqCst);
    let rounds = started();
    for _ in 0..36 {
        tokio::time::advance(Duration::from_secs(5)).await;
        server.settle().await;
    }
    let more = started() - rounds;
    assert!(more <= 4, "{more} rounds in three minutes of failed reads");
    config::fail_catalog_reads_for_tests(&server.running.manager, 0);
    server.load(Y, 1, &named("ys", 3));
    synced(&server, 1).await;
}
