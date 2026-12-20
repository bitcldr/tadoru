//! The gate of a link: asked before the connect, and at each poll of the stream under TLS, from
//! the first octet of the handshake on.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::RootCertStore;

use super::fake::{Fake, Setup, self_signed};
use super::{NAME, by_name, link, zone_policy};
use crate::xot::{LinkFailed, SharedGate, XotClients, ZoneTls};

/// A gate that fails before the connect opens no connection.
///
/// Break: the gate asked after the connect.
#[tokio::test]
async fn a_gate_that_fails_before_the_connect_opens_no_connection() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let shut: SharedGate = Arc::new(|| false);
    let failed = link(&clients, &mut zone, &policy, &entry, &shut).await;
    assert!(
        matches!(failed, Err(LinkFailed::Withdrawn { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;
}

/// A gate that fails after the first poll of the stream, the write of the ClientHello, ends the
/// handshake as withdrawn: the fake reads no plaintext octet.
///
/// Break: the gate over the stream of TLS after the handshake, in place of under it.
#[tokio::test]
async fn a_gate_that_fails_in_the_handshake_ends_it_with_withdrawn() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&polls);
    // The first ask is the one before the connect, the second the write of the ClientHello.
    let gate: SharedGate = Arc::new(move || counted.fetch_add(1, Ordering::SeqCst) < 2);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Withdrawn { .. })),
        "{failed:?}"
    );
    let seen = fake.seen(1).await;
    assert_eq!(seen[0].kind, None);
    assert_eq!(seen[0].plaintext, 0);
}
