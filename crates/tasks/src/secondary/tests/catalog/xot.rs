//! A secondary catalog zone whose own primaries are TLS or QUIC, through the syncs of a started
//! server and fakes of TLS and QUIC: the catalog loads over its channel, the sync makes its
//! members, which load over theirs, and no octet shows a zone in clear. A start, and a move from
//! plain DNS, take a whole transfer at once. A revision that changes nothing of the proof keeps the
//! time of the next try.

use std::time::Duration;

use dns_proto::{KeyPin, RecordType};
use resolver::testing::xot::Setup;
use zone::copy::{CopyHeader, CopyOver, StoredOver};

use super::super::primary::{Primary, Served};
use super::super::xot::{NAME, QuicPrimary, TlsPrimary, ip, shows, trusted};
use super::fixture::{Extras, Synced, catalog_records, content, gate, syncing_with};
use config::Payload;

/// The catalog zone of the tests.
const X: &str = "catalog.test";

/// The two members that X lists.
const ONE: &str = "one.partner.example";
const TWO: &str = "two.partner.example";

/// A failed try of X comes again after an hour alone, so no retry of the timers comes inside a
/// test.
const SLOW: &str = "min_retry = 3600\nmax_retry = 3600\n";

/// A primary of X at serial 10 that lists [`ONE`] and [`TWO`], and of both members at serial 1.
async fn source() -> Primary {
    let listed = [("m1", ONE), ("m2", TWO)];
    Primary::new(&[
        (
            X,
            Served {
                content: Some(content(catalog_records(X, &listed, (0, 0)), 10)),
                ..Served::at(10)
            },
        ),
        (ONE, Served::at(1)),
        (TWO, Served::at(1)),
    ])
    .await
}

/// The `zone.toml` of X with its own list `entry` and `pin`, then `more`.
fn catalog(entry: &str, pin: Option<KeyPin>, more: &str) -> String {
    let pins = pin.map_or_else(String::new, |pin| format!("primary_pins = [\"{pin}\"]\n"));
    format!(
        "name = \"{X}\"\nkind = \"secondary_catalog\"\nprimaries = [\"{entry}\"]\n{pins}\
         member_names = [\"partner.example\"]\n{more}"
    )
}

/// `[member]` with the list `entry` and `pin`.
fn member_table(entry: &str, pin: KeyPin) -> String {
    format!("[member]\nprimaries = [\"{entry}\"]\nprimary_pins = [\"{pin}\"]\n")
}

/// The transport that the header of the copy of the zone at `apex` names, where the revision in
/// force holds the zone and its copy is on the disk.
fn over_of(server: &Synced, apex: &str) -> Option<StoredOver> {
    let snapshot = server.running.live.snapshot();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.apex().to_string() == format!("{apex}."))?;
    let path = zone_store::secondary_copies::path(&server.running.shared.state_root, zone.id());
    let text = std::fs::read_to_string(path).ok()?;
    Some(CopyHeader::read(&text).ok()?.over())
}

/// The whole transfers of X that `source` answered over `over`.
fn wholes(source: &Primary, over: &str) -> usize {
    source
        .asked_of(X)
        .iter()
        .filter(|(asked, qtype)| *asked == over && *qtype == RecordType::AXFR)
        .count()
}

/// The queries of every zone that `source` answered over plain DNS.
fn plain_queries(source: &Primary) -> usize {
    [X, ONE, TWO]
        .iter()
        .flat_map(|apex| source.asked_of(apex))
        .filter(|(over, _)| matches!(*over, "udp" | "tcp"))
        .count()
}

/// Submit `payload` as the revision `name`, and wait until the task followed it.
async fn revised(server: &Synced, name: &str, payload: Payload) {
    let follows = || {
        server
            .running
            .shared
            .hooks
            .follows
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = follows();
    server.running.revise(name, payload);
    server
        .until(
            "the task follows the revision",
            Duration::from_secs(60),
            |_| follows() > before,
        )
        .await;
}

/// Wait until X, [`ONE`] and [`TWO`] each hold a copy over `over`.
async fn all_over(server: &Synced, over: CopyOver) {
    server
        .until(
            "the copies of the catalog and its members",
            Duration::from_secs(600),
            |server| {
                [X, ONE, TWO]
                    .iter()
                    .all(|apex| over_of(server, apex) == Some(StoredOver::Known(over)))
            },
        )
        .await;
}

/// A catalog over pinned TLS with a `[member]` over pinned TLS loads its copy over TLS, the sync
/// makes both members, and each loads over TLS. Each connection starts as TLS and none shows a
/// zone in clear. Then a restart: the catalog plans nothing until its whole transfer, which comes
/// at once, and no member changes. On the real clock, as the handshakes of the fake need. Breaks:
/// a catalog that refuses its own encrypted list, and a start that does not make the catalog due
/// at once.
#[tokio::test]
async fn a_catalog_over_tls_makes_members_over_tls_and_proves_each_start() {
    let source = source().await;
    let (authority, clients) = trusted();
    let leaf = authority.issue(&[NAME]);
    let tls = TlsPrimary::start(ip(41), &source, Setup::dot(leaf.certified())).await;
    let meta = catalog(
        &tls.entry(),
        Some(leaf.pin()),
        &format!("{SLOW}{}", member_table(&tls.entry(), leaf.pin())),
    );
    let server = syncing_with(
        &[(X, meta)],
        true,
        Extras {
            keys: None,
            xot: Some(clients),
        },
    );
    all_over(&server, CopyOver::Tls).await;
    let members = server.members();
    assert_eq!(members.len(), 2, "{members:?}");
    for accepted in tls.relay.accepted() {
        let octets = accepted.octets();
        assert_eq!(octets.get(..2), Some(&[0x16, 0x03][..]), "not TLS");
        for apex in [X, ONE, TWO] {
            assert!(!shows(&octets, apex), "{apex} in clear");
        }
    }
    assert_eq!(plain_queries(&source), 0, "a query over plain DNS");
    server.settle().await;
    let before = (wholes(&source, "tls"), server.syncs().len());
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server
        .until(
            "the whole transfer of the start",
            Duration::from_secs(60),
            |_| wholes(&source, "tls") > before.0,
        )
        .await;
    server.settle().await;
    assert_eq!(server.members(), members);
    assert_eq!(server.syncs().len(), before.1, "a member changed");
    assert_eq!(plain_queries(&source), 0, "a query over plain DNS");
}

/// The same over QUIC, on the real clock, as quinn needs: the catalog and both members load over
/// QUIC. Break: a catalog that refuses its own encrypted list.
#[tokio::test]
async fn a_catalog_over_quic_makes_members_over_quic() {
    let source = source().await;
    let (authority, clients) = trusted();
    let leaf = authority.issue(&[NAME]);
    let quic = QuicPrimary::start(ip(42), &source, Setup::dot(leaf.certified())).await;
    let meta = catalog(
        &quic.entry(),
        Some(leaf.pin()),
        &format!("{SLOW}{}", member_table(&quic.entry(), leaf.pin())),
    );
    let server = syncing_with(
        &[(X, meta)],
        true,
        Extras {
            keys: None,
            xot: Some(clients),
        },
    );
    all_over(&server, CopyOver::Quic).await;
    assert_eq!(server.members().len(), 2);
    assert_eq!(plain_queries(&source), 0, "a query over plain DNS");
}

/// A catalog over plain DNS moves to pinned TLS while it runs: the try of the revision is a whole
/// transfer over TLS at once, and the catalog and its members ask nothing over plain DNS after it.
/// The header of the copy names TLS, and the stamp of the copy that the applier holds keeps TCP,
/// since the whole transfer at the same serial with the same records ends `Current`. On the real
/// clock. Break: no try at once on the turn of the channel.
#[tokio::test]
async fn a_catalog_that_moves_to_tls_takes_a_whole_transfer_at_once() {
    let source = source().await;
    let (authority, clients) = trusted();
    let leaf = authority.issue(&[NAME]);
    let tls = TlsPrimary::start(ip(43), &source, Setup::dot(leaf.certified())).await;
    let server = syncing_with(
        &[(X, catalog(&source.address.to_string(), None, SLOW))],
        true,
        Extras {
            keys: None,
            xot: Some(clients),
        },
    );
    all_over(&server, CopyOver::Tcp).await;
    server.settle().await;
    let plain = plain_queries(&source);
    server.running.revise(
        "tls",
        Payload::ReplaceFile {
            path: super::super::meta_path(X),
            content: catalog(&tls.entry(), Some(leaf.pin()), SLOW),
        },
    );
    server
        .until(
            "the whole transfer over TLS",
            Duration::from_secs(60),
            |_| wholes(&source, "tls") == 1,
        )
        .await;
    server
        .until("the header of TLS", Duration::from_secs(60), |server| {
            over_of(server, X) == Some(StoredOver::Known(CopyOver::Tls))
        })
        .await;
    server.settle().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    server.settle().await;
    assert_eq!(plain_queries(&source), plain, "a query over plain DNS");
    let held = server
        .running
        .manager
        .zones()
        .held_copy(&super::super::zone_id(X))
        .unwrap();
    assert_eq!(held.stamp().over(), StoredOver::Known(CopyOver::Tcp));
}

/// A catalog over TLS whose whole transfer fails on its pin waits for its retry. A revision that
/// changes nothing of its proof, a new zone, starts no try early, and the primary sees no query.
/// The control: a revision that gives it the right pin starts a try at once. Once proven, it keeps
/// the time of its next check across another such revision. Break: every revision that holds a
/// catalog over TLS makes it due at once.
#[tokio::test(start_paused = true)]
async fn an_unrelated_revision_keeps_the_retry_of_a_catalog() {
    let source = source().await;
    let (authority, clients) = trusted();
    let leaf = authority.issue(&[NAME]);
    let tls = TlsPrimary::start(ip(44), &source, Setup::dot(leaf.certified())).await;
    let wrong = KeyPin::new([9; 32]);
    let server = syncing_with(
        &[(X, catalog(&tls.entry(), Some(wrong), SLOW))],
        true,
        Extras {
            keys: None,
            xot: Some(clients),
        },
    );
    server
        .until("the failed try", Duration::from_secs(60), |_| {
            tls.relay.accepts() > 0
        })
        .await;
    server.settle().await;
    tokio::time::advance(Duration::from_secs(30)).await;
    server.settle().await;
    let accepts = tls.relay.accepts();
    revised(
        &server,
        "other",
        Payload::CreateFile {
            path: super::super::meta_path("other.test"),
            content: String::from(
                "name = \"other.test\"\nkind = \"secondary\"\nprimaries = [\"127.0.0.1:9\"]\n",
            ),
        },
    )
    .await;
    tokio::time::advance(Duration::from_secs(120)).await;
    server.settle().await;
    assert_eq!(tls.relay.accepts(), accepts, "an early try");
    assert_eq!(wholes(&source, "tls"), 0);
    server.running.revise(
        "pin",
        Payload::ReplaceFile {
            path: super::super::meta_path(X),
            content: catalog(&tls.entry(), Some(leaf.pin()), SLOW),
        },
    );
    server
        .until("the try of the new pin", Duration::from_secs(60), |_| {
            wholes(&source, "tls") == 1
        })
        .await;
    // The proven catalog keeps the time of its next check across another revision that changes
    // nothing of its proof.
    server.settle().await;
    tokio::time::advance(Duration::from_secs(30)).await;
    server.settle().await;
    let tried = server.running.last(X).3;
    revised(
        &server,
        "another",
        Payload::CreateFile {
            path: super::super::meta_path("another.test"),
            content: String::from(
                "name = \"another.test\"\nkind = \"secondary\"\nprimaries = [\"127.0.0.1:9\"]\n",
            ),
        },
    )
    .await;
    tokio::time::advance(Duration::from_secs(120)).await;
    server.settle().await;
    assert_eq!(server.running.last(X).3, tried, "an early check");
}

/// A secondary over plain DNS loads a copy over TCP, then moves to pinned TLS, whose check finds
/// the copy current and transfers nothing, so no whole transfer over TLS proves it. A hand edit
/// then turns it into a catalog with the same channel: the try of that revision comes at once and
/// is a whole transfer over TLS. On the real clock. Break: no try at once on the turn into a
/// catalog.
#[tokio::test]
async fn a_secondary_that_turns_into_a_catalog_takes_a_whole_transfer_at_once() {
    let source = source().await;
    let (authority, clients) = trusted();
    let leaf = authority.issue(&[NAME]);
    let tls = TlsPrimary::start(ip(45), &source, Setup::dot(leaf.certified())).await;
    let secondary = |entry: &str, pins: &str| {
        format!("name = \"{X}\"\nkind = \"secondary\"\nprimaries = [\"{entry}\"]\n{pins}{SLOW}")
    };
    let server = syncing_with(
        &[(X, secondary(&source.address.to_string(), ""))],
        true,
        Extras {
            keys: None,
            xot: Some(clients),
        },
    );
    server
        .until("the copy over TCP", Duration::from_secs(60), |server| {
            over_of(server, X) == Some(StoredOver::Known(CopyOver::Tcp))
        })
        .await;
    let pins = format!("primary_pins = [\"{}\"]\n", leaf.pin());
    let checked = |source: &Primary| {
        source
            .asked_of(X)
            .iter()
            .filter(|(over, qtype)| *over == "tls" && *qtype == RecordType::SOA)
            .count()
    };
    server.running.revise(
        "tls",
        Payload::ReplaceFile {
            path: super::super::meta_path(X),
            content: secondary(&tls.entry(), &pins),
        },
    );
    server
        .until("the check over TLS", Duration::from_secs(60), |_| {
            checked(&source) >= 1
        })
        .await;
    server.settle().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        wholes(&source, "tls"),
        0,
        "a whole transfer before the turn"
    );
    server.running.revise(
        "catalog",
        Payload::ReplaceFile {
            path: super::super::meta_path(X),
            content: catalog(&tls.entry(), Some(leaf.pin()), SLOW),
        },
    );
    server
        .until(
            "the whole transfer of the turn",
            Duration::from_secs(60),
            |_| wholes(&source, "tls") == 1,
        )
        .await;
}
