//! The triggers of the sync of the secondary catalog zones: a load, a revision, the start, the
//! load of one catalog zone that plans the others, the gap, a load during a round, a catalog zone
//! that is off, and the look of a new catalog zone, at its follow and before its first load. Each
//! test waits for an event with a deadline, and names its planted break.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tadoru_core::UnixSeconds;

use super::super::primary::{Primary, Served};
use super::super::zone_id;
use super::fixture::{
    Synced, catalog_meta, catalog_records, content, gate, named, nowhere, syncing,
};
use config::Payload;

const X: &str = "x.catalog.test";
const Y: &str = "y.catalog.test";
const MAX: &str = "max_members = 200\n";

/// The `zone.toml` path of `apex`.
fn meta_path(apex: &str) -> std::path::PathBuf {
    super::super::meta_path(apex)
}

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

/// Test 1. A load syncs: the primary serves the catalog zone with no member, the start and its
/// rounds end, then a NOTIFY of the primary brings serial 2 with a member, whose load syncs it.
/// Break: `track` takes no look of a catalog zone, so no load is a trigger.
#[tokio::test(start_paused = true)]
async fn a_load_syncs() {
    let mut served = Served::at(1);
    served.content = Some(content(catalog_records(X, &[], (0, 1)), 50));
    let primary = Primary::new(&[(X, served)]).await;
    let server = syncing(&[(X, catalog_meta(X, primary.address, ""))], true);
    server
        .until("the first copy", Duration::from_secs(600), |server| {
            server.running.served(X).0 == Some(1)
        })
        .await;
    server.settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    server.settle().await;
    assert!(server.members().is_empty());
    primary.set(X, |served| {
        served.serial = 2;
        served.content = Some(content(
            catalog_records(X, &[("m1", "one.partner.example")], (0, 1)),
            50,
        ));
    });
    assert!(server.running.notify(X, primary.address, Some(2)).await);
    server
        .until("the member", Duration::from_secs(30), |server| {
            server.members().contains("one.partner.example.")
        })
        .await;
}

/// Test 2. A revision that ends a clash syncs: the catalog zone lists a name that a secondary of
/// the operator holds, refused `clash`. A revision deletes that zone, and the member is made at
/// the same serial. Break: the read of a new revision sets no `wanted`.
#[tokio::test(start_paused = true)]
async fn a_revision_that_ends_a_clash_syncs() {
    let clashing = "taken.partner.example";
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), "")),
            (
                clashing,
                format!(
                    "name = \"{clashing}\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                    nowhere()
                ),
            ),
        ],
        true,
    );
    server.settle().await;
    server.load(X, 1, &[(String::from("t1"), clashing.to_owned())]);
    server
        .until("the clash", Duration::from_secs(60), |server| {
            server
                .report(X)
                .is_some_and(|report| report.refused.len() == 1)
        })
        .await;
    let before = server.syncs().len();
    server.running.revise(
        "end-clash",
        Payload::DeleteFile {
            path: meta_path(clashing),
        },
    );
    synced(&server, before + 1).await;
    assert!(server.members().contains("taken.partner.example."));
    assert_eq!(
        server
            .report(X)
            .unwrap()
            .serial
            .map(|serial| serial.value()),
        Some(1)
    );
}

/// Test 3. The load of one catalog zone plans the others: Y lists a member of X, refused as a
/// clash. X then loads a `coo` of the member to Y, and the round that the load of X asks for
/// plans Y too, which takes the member over with its id. Break: a round plans the catalog zone X
/// alone.
#[tokio::test(start_paused = true)]
async fn the_load_of_one_catalog_plans_the_others() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), "")),
            (Y, catalog_meta(Y, nowhere(), "")),
        ],
        true,
    );
    server.settle().await;
    let member = (String::from("m1"), String::from("one.partner.example"));
    server.load(X, 1, std::slice::from_ref(&member));
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load(Y, 1, std::slice::from_ref(&member));
    server
        .until("the clash in Y", Duration::from_secs(60), |server| {
            server
                .report(Y)
                .is_some_and(|report| report.refused.len() == 1)
        })
        .await;
    server.load_with(
        X,
        2,
        std::slice::from_ref(&member),
        &format!("coo.m1.zones IN PTR {Y}.\n"),
    );
    server
        .until("the move to Y", Duration::from_secs(60), |server| {
            server
                .report(Y)
                .is_some_and(|report| report.refused.is_empty() && report.last_sync.is_some())
                && server.syncs().iter().any(|row| row.catalog == zone_id(Y))
        })
        .await;
    assert!(server.members().contains("one.partner.example."));
}

/// Test 4. 100 triggers inside the gap give one revision: a sync, then 100 loads of the serials 2
/// to 101 inside 60 seconds, one more member each. At 59 seconds no other sync came. Past the
/// gap, one revision holds the members of serial 101, and no other comes in the next 120
/// seconds. Break: no gap.
#[tokio::test(start_paused = true)]
async fn the_triggers_of_the_gap_give_one_revision() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), MAX))], true);
    server.settle().await;
    let members = named("g", 101);
    server.load(X, 1, &members[..1]);
    synced(&server, 1).await;
    let started = tokio::time::Instant::now();
    for serial in 2..=101 {
        server.load(X, serial, &members[..usize::try_from(serial).unwrap()]);
        server.settle().await;
    }
    tokio::time::advance(Duration::from_secs(58)).await;
    server.settle().await;
    assert!(tokio::time::Instant::now() < started + Duration::from_secs(60));
    assert_eq!(server.syncs().len(), 1, "no sync inside the gap");
    synced(&server, 2).await;
    assert_eq!(server.members().len(), 101);
    tokio::time::advance(Duration::from_secs(120)).await;
    server.settle().await;
    assert_eq!(server.syncs().len(), 2);
}

/// Test 11. A start syncs after a crash between a load and its sync: the copy loads while the
/// clock gate does not trust the wall clock, so nothing syncs, and the server stops. The start
/// after it syncs the member, and no look of a catalog zone changed: the start is the only
/// trigger. Break: the first follow sets no `wanted`.
#[tokio::test(start_paused = true)]
async fn a_start_syncs_after_a_crash_between_a_load_and_its_sync() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], false);
    server.settle().await;
    server.load(X, 1, &named("s", 1));
    server.settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    server.settle().await;
    assert!(server.members().is_empty());
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    synced(&server, 1).await;
    assert!(server.members().contains("n0.s.partner.example."));
    assert_eq!(server.hooks().looks_changed.load(Ordering::SeqCst), 0);
}

/// Test 12. A catalog zone that is off: its report says `off`, and no round submits for it. The
/// members stay. Turned on again, its load syncs. Break: a round submits for a catalog zone that
/// is off.
#[tokio::test(start_paused = true)]
async fn a_catalog_that_is_off_syncs_nothing() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let members = named("o", 2);
    server.load(X, 1, &members[..1]);
    synced(&server, 1).await;
    server.settle().await;
    let submits = server.submits();
    server.running.revise(
        "off",
        Payload::ReplaceFile {
            path: meta_path(X),
            content: catalog_meta(X, nowhere(), "enabled = false\n"),
        },
    );
    server
        .until("the state off", Duration::from_secs(60), |server| {
            server
                .report(X)
                .is_some_and(|report| report.state == zone::catalog::CatalogState::Off)
        })
        .await;
    tokio::time::advance(Duration::from_secs(120)).await;
    server.settle().await;
    assert_eq!(
        server.submits(),
        submits,
        "no submit for a catalog zone that is off"
    );
    assert_eq!(server.members().len(), 1, "the members stay");
    server.running.revise(
        "on",
        Payload::ReplaceFile {
            path: meta_path(X),
            content: catalog_meta(X, nowhere(), ""),
        },
    );
    server.settle().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    server.settle().await;
    server.load(X, 2, &members);
    synced(&server, 2).await;
    assert_eq!(server.members().len(), 2);
}

/// Test 14. A load during a round: the round holds between its plan and its submit, a load of
/// serial 3 that lists the members in force comes, and the hook waits until the loop saw it. The
/// submit then plans nothing, so no revision comes. A second round must still end, which the load
/// alone asked for. Break: `wanted` cleared at the end of a round.
#[tokio::test(start_paused = true)]
async fn a_load_during_a_round_asks_for_the_next_round() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let members = named("d", 2);
    server.load(X, 1, &members[..1]);
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    let loader = server.loader(X, 3, members[..1].to_vec());
    let looks = Arc::clone(&server.running.shared);
    let seen = server.hooks().looks_changed.load(Ordering::SeqCst);
    *server.hooks().between.lock().unwrap() = Some(Box::new(move |_| {
        loader();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while looks.hooks.catalog.looks_changed.load(Ordering::SeqCst) == seen {
            assert!(std::time::Instant::now() < end, "the loop saw no load");
            std::thread::sleep(Duration::from_millis(2));
        }
    }));
    let rounds = server.rounds();
    server.load(X, 2, &members);
    server
        .until("the round of the load", Duration::from_secs(30), |server| {
            server.rounds() >= rounds + 2
        })
        .await;
    assert_eq!(server.syncs().len(), 1, "the held submit planned nothing");
}

/// The look of a new catalog zone is taken when the revision that adds it is followed, before its
/// first try. A round that the revision asks for is held until the first copy of the new catalog
/// zone loaded, so that load is the only trigger left, and it syncs the member. Break: the look
/// of a new catalog zone taken at the next turn of the loop.
#[tokio::test(start_paused = true)]
async fn the_first_load_of_a_new_catalog_is_a_trigger() {
    let mut served = Served::at(1);
    served.content = Some(content(
        catalog_records(X, &[("m1", "one.partner.example")], (0, 1)),
        50,
    ));
    let primary = Primary::new(&[(X, served)]).await;
    let server = syncing(&[(Y, catalog_meta(Y, nowhere(), ""))], true);
    server.settle().await;
    server.load(Y, 1, &named("y", 1));
    synced(&server, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.settle().await;
    server.load(Y, 2, &named("y", 2));
    let live = Arc::clone(&server.running.live);
    *server.hooks().between.lock().unwrap() = Some(Box::new(move |_| {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while live
            .snapshot()
            .zones
            .iter()
            .find(|zone| zone.id() == &zone_id(X))
            .and_then(zone::Zone::held_soa)
            .is_none()
        {
            assert!(
                std::time::Instant::now() < end,
                "the new catalog zone loads"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }));
    server.running.revise(
        "add-x",
        Payload::CreateFile {
            path: meta_path(X),
            content: catalog_meta(X, primary.address, ""),
        },
    );
    server
        .until(
            "the member of the new catalog",
            Duration::from_secs(60),
            |server| server.members().contains("one.partner.example."),
        )
        .await;
}

/// The look of a new catalog zone is taken at the follow of the revision that adds it. X comes with
/// a primary that answers nothing, and the rounds end while X holds no copy. A load of X by hand is
/// then the only trigger: it syncs the member within 5 seconds. Break: no look taken for a new
/// catalog zone.
#[tokio::test(start_paused = true)]
async fn a_new_catalog_zone_with_no_copy_waits_for_its_first_load() {
    let server = syncing(&[(Y, catalog_meta(Y, nowhere(), ""))], true);
    server.settle().await;
    let follows = || server.running.shared.hooks.follows.load(Ordering::SeqCst);
    let (followed, rounds) = (follows(), server.rounds());
    server.running.revise(
        "add-x",
        Payload::CreateFile {
            path: super::super::meta_path(X),
            content: catalog_meta(X, nowhere(), ""),
        },
    );
    server
        .until(
            "the round of the revision",
            Duration::from_secs(60),
            |server| {
                server.running.shared.hooks.follows.load(Ordering::SeqCst) > followed
                    && server.rounds() > rounds
            },
        )
        .await;
    // Each round that the revision, its first tries and their retries ask for ends: no round
    // starts for 70 seconds, longer than any wait of a retry. So the load is the only trigger.
    let (mut rounds, mut quiet) = (server.rounds(), 0);
    for _ in 0..60 {
        tokio::time::advance(Duration::from_secs(5)).await;
        server.settle().await;
        quiet = if server.rounds() == rounds {
            quiet + 5
        } else {
            0
        };
        rounds = server.rounds();
        if quiet >= 70 {
            break;
        }
    }
    assert!(quiet >= 70, "the rounds end");
    assert!(!server.members().contains("n0.m.partner.example."));
    server.load(X, 1, &named("m", 1));
    server
        .until("the member of X", Duration::from_secs(5), |server| {
            server.members().contains("n0.m.partner.example.")
        })
        .await;
}

/// The look of a new catalog zone comes from the published zones at its follow, so a copy that
/// loads before the next look of the loop is a trigger. A sync follows X in the zones where X holds
/// no copy, and its next look takes the zones where X loaded. Break: the look of a new catalog
/// zone taken at the next turn of the loop.
#[tokio::test(start_paused = true)]
async fn a_copy_that_loads_before_the_next_look_is_a_trigger() {
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    let unloaded = server.running.live.snapshot();
    server.load(X, 1, &named("m", 1));
    let loaded = server.running.live.snapshot();
    let mut syncs = crate::secondary::catalog::Syncs::new(Arc::default(), gate(true));
    syncs.follow(std::collections::BTreeSet::from([zone_id(X)]), &unloaded);
    assert!(syncs.take_wanted(), "the revision is a trigger");
    syncs.track(&loaded, &server.running.shared);
    assert!(
        syncs.take_wanted(),
        "the first load of the new catalog zone is a trigger"
    );
}

/// A catalog zone that a revision removes during a round gets no report back from that round. X
/// lists no member. In a round, right before the plan of Y, a revision deletes X, and the plan of Y
/// waits until the task follows it. After the round, X has no report. Break: the end of a round
/// writes the report of each catalog zone that it saw.
#[tokio::test(start_paused = true)]
async fn a_catalog_that_a_revision_removes_during_a_round_has_no_report() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), "")),
            (Y, catalog_meta(Y, nowhere(), "")),
        ],
        true,
    );
    server.settle().await;
    server.load(X, 1, &[]);
    server
        .until("the report of X", Duration::from_secs(30), |server| {
            server
                .report(X)
                .is_some_and(|report| report.serial.is_some())
        })
        .await;
    server.settle().await;
    let shared = Arc::clone(&server.running.shared);
    let followed = shared.hooks.follows.load(Ordering::SeqCst);
    let plans = std::sync::atomic::AtomicUsize::new(0);
    *server.hooks().each_plan.lock().unwrap() = Some(Arc::new(move |manager| {
        if plans.fetch_add(1, Ordering::SeqCst) != 1 {
            return;
        }
        let delete = Payload::DeleteFile {
            path: super::super::meta_path(X),
        };
        manager
            .submit(
                super::super::command("gone", delete),
                UnixSeconds::new(super::super::NOW + 50_000),
            )
            .unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while shared.hooks.follows.load(Ordering::SeqCst) == followed {
            assert!(
                std::time::Instant::now() < end,
                "the task follows the delete"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }));
    let rounds = server.rounds();
    server.load(Y, 1, &[]);
    server
        .until(
            "the round of the delete",
            Duration::from_secs(30),
            |server| server.rounds() > rounds,
        )
        .await;
    server.settle().await;
    assert!(server.report(X).is_none(), "{:?}", server.report(X));
}
