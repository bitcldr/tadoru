//! The waits of a link, read before each step: tokio polls a future that is ready before its
//! timer, so a wait that passed while a step was ready would not stop it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::RootCertStore;
use tokio::time::Instant;

use super::fake::{Fake, Setup, self_signed};
use super::{NAME, by_name, open, zone_policy};
use crate::UpstreamClient;
use crate::xot::{LinkFailed, SharedGate, XotClients, ZoneTls};

/// A link whose wait passed before the dial connects nowhere.
///
/// Break: no read of the wait before the dial.
#[tokio::test]
async fn a_wait_that_passed_before_the_dial_connects_nowhere() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let gate = open();
    let failed = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, Instant::now(), &gate)
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;
}

/// A handshake that ends after the wait gives no link, though each of its polls was ready. The
/// gate holds each poll of the stream past the wait, after the ask at admission, so the stream
/// never answers `Pending` once the wait passed and the timer never fires.
///
/// Break: no read of the wait before the link is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_that_ends_past_the_wait_gives_no_link() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let asks = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asks);
    let gate: SharedGate = Arc::new(move || {
        if counted.fetch_add(1, Ordering::SeqCst) > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        true
    });
    let until = Instant::now() + Duration::from_millis(100);
    let failed = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, until, &gate)
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    assert!(asks.load(Ordering::SeqCst) > 2, "the handshake did not run");
}
