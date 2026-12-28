//! Test 10 of the catalog zones: the bounds of a transfer of a catalog zone and of its copy. A
//! transfer past a bound, and a copy past the bound of its records, load nothing, and the copy
//! that serves stays. A plain secondary keeps the bounds of a secondary.

use std::sync::Arc;
use std::time::Duration;

use super::super::primary::{Content, Primary, Served};
use super::super::{Running, meta, zone_id};
use super::fixture::{catalog_meta, catalog_records, content, started};

const CATALOG: &str = "catalog.test";
const PLAIN: &str = "plain.test";

/// The content of the catalog zone with `filler` records of `strings` strings below `ext`, so the
/// zone holds `filler + 3` records with its SOA, `per_message` records in each message.
fn filled(filler: usize, strings: usize, per_message: usize) -> Arc<Content> {
    content(
        catalog_records(CATALOG, &[("m1", "one.partner.example")], (filler, strings)),
        per_message,
    )
}

/// The filler that makes a catalog zone of `records` records with its SOA.
fn of(records: usize) -> usize {
    records - 4
}

/// Serve the catalog zone at `serial` with `content`.
fn serve(primary: &Primary, serial: u32, content: Arc<Content>) {
    primary.set(CATALOG, |served| {
        served.serial = serial;
        served.content = Some(content);
    });
}

/// Ask for a try of the catalog zone past the floor, and wait for its end. Gives its words.
async fn tried(running: &Running) -> String {
    tokio::time::advance(zone::REFRESH_FLOOR + Duration::from_secs(1)).await;
    let before = running.ended();
    let (answer, answered) = tokio::sync::oneshot::channel();
    running
        .asks
        .try_send(zone::RefreshAsk {
            zone: zone_id(CATALOG),
            full: false,
            root: None,
            apex: None,
            reply: Box::new(move |asked| answer.send(asked).is_ok()),
        })
        .unwrap();
    let asked = tokio::time::timeout(Duration::from_secs(5), answered)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(asked, zone::RefreshAsked::Started { .. }),
        "{asked:?}"
    );
    running
        .until("the end of the try", Duration::from_secs(900), |running| {
            running.ended() > before
        })
        .await;
    running.last(CATALOG).2
}

/// A primary of the catalog zone at `serial` with `content`, and a server that loaded that copy.
async fn loaded(serial: u32, content: Arc<Content>) -> (Primary, Running) {
    let mut catalog = Served::at(serial);
    catalog.content = Some(content);
    let primary = Primary::new(&[(CATALOG, catalog)]).await;
    let running = started(&[(CATALOG, catalog_meta(CATALOG, primary.address, ""))]);
    running
        .until("the first copy", Duration::from_secs(900), |running| {
            running.served(CATALOG).0 == Some(serial)
        })
        .await;
    (primary, running)
}

/// A catalog transfer past each bound keeps the old catalog: 20,001 records, 9 MB in 17,003
/// records, and 2,049 messages. A plain secondary of 20,001 records loads. Break: the bounds of a
/// secondary for a catalog zone (`catalog_limits` not used), which the octets and the messages
/// catch.
#[tokio::test(start_paused = true)]
async fn a_catalog_transfer_past_a_bound_keeps_the_old_catalog() {
    let mut catalog = Served::at(1);
    catalog.content = Some(filled(1, 1, 100));
    let mut plain = Served::at(1);
    plain.content = Some(content(
        catalog_records(PLAIN, &[("m1", "one.partner.example")], (of(20_001), 1)),
        150,
    ));
    let primary = Primary::new(&[(CATALOG, catalog), (PLAIN, plain)]).await;
    let running = started(&[
        (CATALOG, catalog_meta(CATALOG, primary.address, "")),
        (PLAIN, meta(PLAIN, &[primary.address], "")),
    ]);
    running
        .until("both first copies", Duration::from_secs(900), |running| {
            running.served(CATALOG).0 == Some(1) && running.served(PLAIN).0 == Some(1)
        })
        .await;

    serve(&primary, 2, filled(of(20_001), 1, 150));
    let words = tried(&running).await;
    assert!(words.contains("records"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(1));

    serve(&primary, 2, filled(17_000, 2, 100));
    let words = tried(&running).await;
    assert!(words.contains("octets"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(1));

    serve(&primary, 2, filled(2_100, 1, 1));
    let words = tried(&running).await;
    assert!(words.contains("messages"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(1));
}

/// A copy of 15,000 records and an IXFR that adds 10,000 is refused, and so is an IXFR that adds one
/// record to a copy at the bound: the try asks the next primary, and the copy stays. A copy of
/// exactly 20,000 records loads. Break: no count of the records of a copy after `base.apply`.
#[tokio::test(start_paused = true)]
async fn a_catalog_copy_past_the_bound_after_an_ixfr_keeps_the_old_catalog() {
    let (primary, running) = loaded(2, filled(of(15_000), 1, 150)).await;
    let base = catalog_records(CATALOG, &[("m1", "one.partner.example")], (of(15_000), 1));
    let added = catalog_records(CATALOG, &[], (10_000, 1))
        .into_iter()
        .skip(2)
        .map(|record| {
            let owner = super::super::primary::name(&format!("a{}", record.name));
            dns_proto::Record::new(owner, record.class, record.ttl, record.rdata)
        })
        .collect::<Vec<_>>();
    primary.set(CATALOG, |served| {
        served.serial = 3;
        served.content = Some(Arc::new(Content {
            records: base.clone(),
            per_message: 150,
            ixfr: Some((2, Vec::new(), added.clone())),
        }));
    });
    let words = tried(&running).await;
    assert!(words.contains("a catalog zone holds at most"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(2));

    // Exactly 20,000 records load, and one more by IXFR is refused.
    serve(&primary, 4, filled(of(20_000), 1, 150));
    tried(&running).await;
    assert_eq!(running.served(CATALOG).0, Some(4));
    let one = vec![added[0].clone()];
    primary.set(CATALOG, |served| {
        served.serial = 5;
        served.content = Some(Arc::new(Content {
            records: catalog_records(CATALOG, &[("m1", "one.partner.example")], (of(20_000), 1)),
            per_message: 150,
            ixfr: Some((4, Vec::new(), one)),
        }));
    });
    let words = tried(&running).await;
    assert!(words.contains("a catalog zone holds at most"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(4));
}

/// An IXFR whose differences pass the bound of the records asks AXFR once, which loads a zone of
/// 12,000. An AXFR after such an IXFR is held to the bound too. Break: no AXFR after an IXFR past a
/// bound.
#[tokio::test(start_paused = true)]
async fn an_axfr_follows_catalog_differences_past_the_bound() {
    let (primary, running) = loaded(4, filled(of(20_000), 1, 150)).await;

    // Differences past the bound, whose whole zone holds 12,000 records: AXFR loads it.
    let many = catalog_records(CATALOG, &[], (21_000, 1));
    primary.set(CATALOG, |served| {
        served.serial = 6;
        served.content = Some(Arc::new(Content {
            records: catalog_records(CATALOG, &[("m1", "one.partner.example")], (of(12_000), 1)),
            per_message: 150,
            ixfr: Some((4, many.clone(), Vec::new())),
        }));
    });
    tried(&running).await;
    assert_eq!(
        running.served(CATALOG).0,
        Some(6),
        "{}",
        running.last(CATALOG).2
    );

    // The same differences, whose whole zone passes the bound: the AXFR fails too.
    primary.set(CATALOG, |served| {
        served.serial = 7;
        served.content = Some(Arc::new(Content {
            records: catalog_records(CATALOG, &[("m1", "one.partner.example")], (of(20_001), 1)),
            per_message: 150,
            ixfr: Some((6, many, Vec::new())),
        }));
    });
    let words = tried(&running).await;
    assert!(words.contains("records"), "{words}");
    assert_eq!(running.served(CATALOG).0, Some(6));
}

/// A copy past the bound of records that no transfer brought: a load by hand of a copy of a
/// catalog zone with 20,000 records more below `ext`, as a copy on the disk at a start or a zone
/// that turned into a catalog zone holds one. The plan reads it as broken, and nothing syncs.
/// Break: the bound held by the transfer alone.
#[tokio::test(start_paused = true)]
async fn a_copy_past_the_bound_that_no_transfer_brought_is_broken() {
    let server = super::fixture::syncing(
        &[(
            CATALOG,
            catalog_meta(CATALOG, super::fixture::nowhere(), ""),
        )],
        true,
    );
    server.settle().await;
    let more: String = (0..20_000)
        .map(|at| format!("r{at}.ext IN TXT \"x\"\n"))
        .collect();
    server.load_with(CATALOG, 1, &super::fixture::named("b", 1), &more);
    server
        .until("a broken plan", Duration::from_secs(60), |server| {
            server
                .report(CATALOG)
                .is_some_and(|report| report.state == zone::catalog::CatalogState::Broken)
        })
        .await;
    let reason = server.report(CATALOG).and_then(|report| report.reason);
    assert!(
        reason
            .as_deref()
            .is_some_and(|reason| reason.contains("records")),
        "{reason:?}"
    );
    assert_eq!(server.submits(), 0);
}
