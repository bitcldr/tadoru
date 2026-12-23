//! The members of secondary catalog zones whose `[member]` gives TLS, through the syncs of a started
//! server: no sync gives a member another channel than the table of its catalog, at a removal and a
//! later add, at a new label, across a restart, and at a move to another catalog of the node.

use std::time::Duration;

use dns_proto::KeyPin;

use super::fixture::{Synced, catalog_meta, gate, nowhere, syncing};

const X: &str = "x.catalog.test";
const Y: &str = "y.catalog.test";

/// The member of the tests.
const ONE: &str = "one.partner.example";

/// `[member]` over TLS with the pin of `fill`.
fn tls_member(fill: u8) -> String {
    format!(
        "[member]\nprimaries = [\"tls://192.0.2.70\"]\nprimary_pins = [\"{}\"]\n",
        KeyPin::new([fill; 32])
    )
}

/// A label and a name of a member, as a catalog lists it.
fn member(label: &str, name: &str) -> (String, String) {
    (label.to_owned(), name.to_owned())
}

/// The pins in force of the member at `apex` of the revision in force, where it is a member over
/// TLS, and whether its own `zone.toml` writes no `primaries`.
fn channel_of(server: &Synced, apex: &str) -> (Option<Vec<KeyPin>>, bool) {
    let snapshot = server.running.live.snapshot();
    let Some(zone) = snapshot
        .zones
        .iter()
        .find(|zone| zone.apex().to_string() == format!("{apex}."))
    else {
        return (None, false);
    };
    let pins = snapshot
        .encrypted_secondaries
        .get(zone.id())
        .map(|encrypted| encrypted.pins().to_vec());
    let generations = server.running.manager.generations();
    let files = generations
        .files(generations.current().unwrap().unwrap())
        .unwrap();
    let path = std::path::PathBuf::from(format!("zones/{}/zone.toml", zone.id()));
    let own = files
        .get(&path)
        .is_some_and(|(text, _)| !String::from_utf8_lossy(text).contains("primaries"));
    (pins, own)
}

/// Wait until the ledger holds `count` syncs, then leave the gap of the syncs behind.
async fn synced(server: &Synced, count: usize) {
    server
        .until(
            &format!("{count} syncs"),
            Duration::from_secs(600),
            |server| server.syncs().len() >= count,
        )
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
}

/// A member made by X takes the TLS list and the pins of `[member]` of X, and its own file writes
/// no `primaries`. A removal by the producer and a later add, with a restart between the two, make
/// it again with the same channel, and so do a new label and a restart. A `coo` to Y, whose `[member]` gives TLS with other pins,
/// moves it with the channel of Y. Break: the channel of a member from its own file.
#[tokio::test(start_paused = true)]
async fn a_member_of_a_tls_table_keeps_tls_through_each_sync() {
    let server = syncing(
        &[
            (X, catalog_meta(X, nowhere(), &tls_member(1))),
            (Y, catalog_meta(Y, nowhere(), &tls_member(2))),
        ],
        true,
    );
    server.settle().await;
    let x_pins = Some(vec![KeyPin::new([1; 32])]);
    let three = vec![
        member("m1", ONE),
        member("m2", "two.partner.example"),
        member("m3", "three.partner.example"),
    ];
    server.load(X, 1, &three);
    synced(&server, 1).await;
    assert_eq!(channel_of(&server, ONE), (x_pins.clone(), true), "made");
    server.load(X, 2, &three[1..]);
    synced(&server, 2).await;
    assert_eq!(channel_of(&server, ONE).0, None, "removed");
    // A restart between the removal and the add keeps no state of the member, and the add makes
    // it again from the table of its catalog.
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server.settle().await;
    assert_eq!(channel_of(&server, ONE).0, None, "removed across a restart");
    server.load(X, 3, &three);
    synced(&server, 3).await;
    assert_eq!(
        channel_of(&server, ONE),
        (x_pins.clone(), true),
        "added again"
    );
    let relabelled = vec![member("n1", ONE), three[1].clone(), three[2].clone()];
    server.load(X, 4, &relabelled);
    synced(&server, 4).await;
    assert_eq!(
        channel_of(&server, ONE),
        (x_pins.clone(), true),
        "a new label"
    );
    let server = server.restarted(Duration::from_secs(10), gate(true)).await;
    server.settle().await;
    assert_eq!(channel_of(&server, ONE), (x_pins, true), "a restart");
    let before = server.syncs().len();
    server.load(Y, 1, std::slice::from_ref(&relabelled[0]));
    server
        .until("the clash in Y", Duration::from_secs(60), |server| {
            server
                .report(Y)
                .is_some_and(|report| report.refused.len() == 1)
        })
        .await;
    tokio::time::advance(Duration::from_secs(61)).await;
    server.load_with(X, 5, &relabelled, &format!("coo.n1.zones IN PTR {Y}.\n"));
    server
        .until("the move to Y", Duration::from_secs(120), |server| {
            server.syncs().len() > before
                && channel_of(server, ONE).0 == Some(vec![KeyPin::new([2; 32])])
        })
        .await;
    assert!(channel_of(&server, ONE).1, "the member writes no primaries");
}
