//! The clock of the accounts of the sync of the secondary catalog zones, through a started server:
//! a wall clock that moves during the read of a start or before its query, a wall clock that steps
//! back before the syncs that it stamps, a recovery that finishes a sync by a clock that nothing
//! trusted, and a pause around the reading that the clock gate trusts, at the end of a day. In each,
//! X spends the window of `NEW_APEXES`, and a new name of X after the restart is refused. Each test
//! waits for an event with a deadline, and names its planted break.

use std::sync::Arc;
use std::time::Duration;

use super::fixture::{Synced, catalog_meta, gate, named, nowhere, syncing};

const X: &str = "x.catalog.test";
const MAX: &str = "max_members = 200\n";
const NEW: &str = "new.partner.example";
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

/// Members, each a label and a name.
type Members = Vec<(String, String)>;

/// The members of X after its two syncs: 100 of series `p` and then 100 of series `q`, with 50
/// of `p` dropped, so 200 new names stand in the window and the server holds the 150 members.
fn spent() -> (Members, Members) {
    let (p, q) = (named("p", 100), named("q", 100));
    let second = [&p[50..], &q[..]].concat();
    (p, second)
}

/// The two syncs of [`spent`], 61 seconds apart, with the gap of the second over.
async fn spend(server: &Synced) -> Members {
    let (first, second) = spent();
    let had = server.syncs().len();
    server.load(X, 1, &first);
    synced(server, had + 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(X, 2, &second);
    synced(server, had + 2).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    second
}

/// Load serial 3 of X, with the members of `kept` and one new name, and wait for its plan once the
/// pace is known: the window refuses the new name, and two minutes later it still does, so no
/// entry of the window that the start made left it early.
async fn refused_new(server: &Synced, kept: &[(String, String)]) {
    let mut more = kept.to_vec();
    more.push((String::from("new"), String::from(NEW)));
    server.load(X, 3, &more);
    server
        .until("the plan of serial 3", Duration::from_secs(600), |server| {
            server.report(X).is_some_and(|report| {
                report.serial.is_some_and(|serial| serial.value() == 3)
                    && report.state != zone::catalog::CatalogState::Paced
            })
        })
        .await;
    for _ in 0..24 {
        tokio::time::advance(Duration::from_secs(5)).await;
        server.settle().await;
    }
    assert!(
        !server.members().contains(&format!("{NEW}.")),
        "the window is full: {:?}",
        server.report(X)
    );
    assert_eq!(server.budget_refused(X), 1, "{:?}", server.report(X));
}

/// The read of a start maps its rows by the clock of the accounts, which the clock gate trusted.
/// X spends the window, and the server restarts with a gate that waits. Once the gate trusts the
/// wall clock, the wall clock jumps 25 hours ahead between the query of the ledger and the map of
/// its rows, and a new name of X is still refused. Break: the rows mapped by a reading of the wall
/// clock after the query.
#[tokio::test(start_paused = true)]
async fn a_wall_clock_that_moves_during_the_read_of_a_start_moves_no_row() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let kept = spend(&server).await;
    let waiting = gate(false);
    let server = server
        .restarted(Duration::from_secs(10), Arc::clone(&waiting))
        .await;
    let wall = server.running.shared.wall;
    *server.hooks().read.lock().unwrap() = Some(Box::new(move |_| wall.shift(25 * 3600)));
    waiting.witness();
    refused_new(&server, &kept).await;
    assert!(
        server.hooks().read.lock().unwrap().is_none(),
        "the read of the start ran"
    );
}

/// A wall clock that steps back stamps no sync early. The clock gate trusts the wall clock in the
/// first round, then the wall clock steps back 25 hours, and X spends the window. The wall clock is set
/// right, and the server restarts: the start finds both syncs within the day, so a new name of X
/// is refused. Break: a sync stamped by the wall clock alone.
#[tokio::test(start_paused = true)]
async fn a_wall_clock_that_steps_back_stamps_no_sync_early() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    // The first round asks the gate, which trusts the wall clock before it steps back.
    server
        .until("the first round", Duration::from_secs(30), |server| {
            server.rounds() >= 1
        })
        .await;
    server.settle().await;
    server.shift(-25 * 3600);
    let kept = spend(&server).await;
    server.shift(25 * 3600);
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    refused_new(&server, &kept).await;
}

/// The recovery of a start finishes a sync by a clock that nothing trusted. The write of
/// `activated` of the second sync of X fails, so its row stays `staged`, and the server restarts
/// with its applier 25 hours behind. The recovery activates the row with that time. The task
/// counts the row a day from the moment that its gate trusted the clock, so a new name of X is
/// refused, and it stamps the row with that moment. Break: the recovery writes no mark on the
/// row, so its time counts.
#[tokio::test(start_paused = true)]
async fn a_sync_that_the_recovery_finishes_counts_from_the_trusted_start() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let (first, second) = spent();
    server.load(X, 1, &first);
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    config::fail_next_activation_for_tests(&server.running.manager);
    server.load(X, 2, &second);
    synced(&server, 2).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    let staged = server
        .syncs()
        .iter()
        .map(|row| row.revision)
        .max()
        .expect("a sync");
    let started = server.wall() + 10;
    let server = server
        .restarted_with(Duration::from_secs(10), gate(true), -25 * 3600)
        .await;
    refused_new(&server, &second).await;
    let at = server.finished(staged.value());
    assert!(
        at >= started - 1,
        "the start stamps the row by its trusted clock: {at} against {started}"
    );
}

/// The query of a start reads the clock of the accounts too. X spends the window, the server
/// restarts with a gate that waits, and once the gate trusts the wall clock, the wall clock jumps
/// 25 hours ahead right before the query of the ledger. A new name of X is still refused. Break:
/// the cutoff of the query read from the wall clock.
#[tokio::test(start_paused = true)]
async fn a_wall_clock_that_moves_before_the_query_of_a_start_moves_no_row() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let kept = spend(&server).await;
    let waiting = gate(false);
    let server = server
        .restarted(Duration::from_secs(10), Arc::clone(&waiting))
        .await;
    let wall = server.running.shared.wall;
    *server.hooks().query.lock().unwrap() = Some(Box::new(move |_| wall.shift(25 * 3600)));
    waiting.witness();
    refused_new(&server, &kept).await;
    assert!(
        server.hooks().query.lock().unwrap().is_none(),
        "the query of the start ran"
    );
}

/// One sync of X with 199 new names, so one name is left in the window. Gives the members and the
/// time of the sync in the ledger.
async fn spend_199(server: &Synced) -> (Members, i64) {
    let members = named("p", 199);
    server.load(X, 1, &members);
    synced(server, 1).await;
    let revision = server
        .syncs()
        .iter()
        .map(|row| row.revision)
        .max()
        .expect("a sync");
    (members, server.finished(revision.value()))
}

/// Load serial 2 of X, which drops two members of `kept` and lists two new names, and wait for its
/// plan once the pace is known, within 5 seconds: the window takes one of the two.
async fn one_of_two(server: &Synced, kept: &[(String, String)]) {
    let mut more = kept[2..].to_vec();
    more.push((String::from("na"), String::from("na.partner.example")));
    more.push((String::from("nb"), String::from("nb.partner.example")));
    server.load(X, 2, &more);
    server
        .until("the plan of serial 2", Duration::from_secs(5), |server| {
            server.report(X).is_some_and(|report| {
                report.serial.is_some_and(|serial| serial.value() == 2)
                    && report.state != zone::catalog::CatalogState::Paced
            })
        })
        .await;
    let members = server.members();
    let made = ["na.partner.example.", "nb.partner.example."]
        .iter()
        .filter(|name| members.contains(**name))
        .count();
    assert_eq!(made, 1, "the window held one name: {:?}", server.report(X));
}

/// A pause between the reading of the monotonic clock and the reading of the wall clock that the
/// gate trusts ends no day early. X adds 199 new names, and the server restarts 5 seconds before
/// the day of that sync ends, with a gate that waits. The monotonic reading before the reading of
/// the gate comes 10 seconds early, as after a pause. The query and the map of the start read the
/// earliest clock, so the sync still counts, and of two new names one is made. Break: the clock of
/// the accounts from the monotonic reading before alone.
#[tokio::test(start_paused = true)]
async fn a_pause_before_the_reading_of_the_gate_ends_no_day_early() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let (members, stamp) = spend_199(&server).await;
    let at = stamp + DAY - 5;
    let after = Duration::from_secs((at - server.wall()).unsigned_abs());
    let waiting = gate(false);
    let server = server.restarted(after, Arc::clone(&waiting)).await;
    *server.hooks().sample.lock().unwrap() = Some(Box::new(|(before, wall, after)| {
        (before - Duration::from_secs(10), wall, after)
    }));
    waiting.witness();
    one_of_two(&server, &members).await;
}

/// A pause between the reading of the wall clock that the gate trusts and the monotonic reading
/// after it stamps no sync early. The gate trusts the wall clock in a round whose monotonic reading
/// after comes 10 seconds late, as after a pause. The wall clock steps back 25 hours, so it plays
/// no part in the stamp, and X adds 199 new names. The wall clock is set right, and the server
/// restarts 5 seconds before the true day of the sync ends: the sync still counts, and of two new
/// names one is made. Break: a stamp of the earliest clock.
#[tokio::test(start_paused = true)]
async fn a_pause_after_the_reading_of_the_gate_stamps_no_sync_early() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], false);
    server.settle().await;
    *server.hooks().sample.lock().unwrap() = Some(Box::new(|(before, wall, after)| {
        (before, wall, after + Duration::from_secs(10))
    }));
    server.sync.1.witness();
    server
        .until(
            "the gate trusts the clock",
            Duration::from_secs(60),
            |server| server.hooks().sample.lock().unwrap().is_none() && server.rounds() > 0,
        )
        .await;
    server.settle().await;
    // The sync comes later than the pause, so the earliest clock reads 10 seconds behind.
    tokio::time::advance(Duration::from_secs(30)).await;
    server.settle().await;
    server.shift(-25 * 3600);
    let (members, _) = spend_199(&server).await;
    let ended = server.wall() + 25 * 3600;
    server.shift(25 * 3600);
    let at = ended + DAY - 5;
    let after = Duration::from_secs((at - server.wall()).unsigned_abs());
    let server = server.restarted(after, gate(true)).await;
    one_of_two(&server, &members).await;
}
