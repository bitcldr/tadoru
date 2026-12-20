//! The client identity that a zone shows, and the sessions of a zone: a link resumes where the
//! policy and the identity are the ones of its sessions, and makes a full handshake where either
//! moved.

use std::sync::Arc;
use std::time::Duration;

use rustls::{HandshakeKind, RootCertStore};

use super::fake::{Clients, Fake, Setup, self_signed};
use super::{NAME, by_name, link, linked_and_closed, open, zone_policy};
use crate::xot::hooks::Step;
use crate::xot::verify::Refusal;
use crate::xot::{LinkFailed, XotClients, ZoneTls};

/// A fake that asks for a client certificate and takes a client with none, and the pin that it
/// shows.
async fn asking() -> (Fake, dns_proto::KeyPin) {
    let leaf = self_signed(&[NAME]);
    let mut setup = Setup::dot(leaf.certified());
    setup.clients = Clients::Asked;
    (Fake::start(setup).await, leaf.pin())
}

fn empty() -> Arc<RootCertStore> {
    Arc::new(RootCertStore::empty())
}

/// A zone that shows the client certificate shows the key in force.
///
/// Break: the resolver of no key for a zone that shows one.
#[tokio::test]
async fn a_zone_that_shows_a_client_certificate_shows_the_key_in_force() {
    let (fake, pin) = asking().await;
    let identity = self_signed(&["client.lab.test"]);
    let clients = XotClients::new(empty());
    clients.show(Some(identity.certified()));
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[pin], true);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    assert_eq!(fake.seen(1).await[0].client_pin, Some(identity.pin()));
}

/// A zone that shows a client certificate, with no identity in force, connects nowhere. A zone
/// that shows none connects.
///
/// Break: a zone with no identity that connects first.
#[tokio::test]
async fn a_zone_with_no_identity_fails_with_tls_no_identity_and_connects_nowhere() {
    let (fake, pin) = asking().await;
    let clients = XotClients::new(empty());
    let entry = by_name(NAME, &fake);
    let gate = open();
    let showing = zone_policy(&entry, &[pin], true);
    let mut zone = ZoneTls::new(&clients, showing.clone()).unwrap();
    let failed = link(&clients, &mut zone, &showing, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::NoIdentity { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;

    let plain = zone_policy(&entry, &[pin], false);
    let mut zone = ZoneTls::new(&clients, plain.clone()).unwrap();
    assert!(
        link(&clients, &mut zone, &plain, &entry, &gate)
            .await
            .is_ok()
    );
}

/// A second link of a zone resumes the session of the first: one verifier and one resolver for
/// each configuration, never one for each link. The close of the first link reads the tickets
/// that came after the handshake.
///
/// Break: a new verifier for each link, or a close that reads no close-notify.
#[tokio::test]
async fn a_second_link_of_a_zone_resumes_its_session() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(empty());
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    let kinds: Vec<_> = fake.seen(2).await.iter().map(|seen| seen.kind).collect();
    assert_eq!(
        kinds,
        [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)]
    );
}

/// After a replace, the next link of the same `ZoneTls` makes a full handshake and shows the new
/// key. Before it, a resumed link shows the old key, which the primary restores from the session.
///
/// Break: no check of the turn of the identity at admission.
#[tokio::test]
async fn after_a_replace_the_next_link_makes_a_full_handshake_and_the_primary_sees_the_new_pin() {
    let (fake, pin) = asking().await;
    let (first, second) = (self_signed(&["a.lab.test"]), self_signed(&["b.lab.test"]));
    let clients = XotClients::new(empty());
    clients.show(Some(first.certified()));
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[pin], true);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    clients.show(Some(second.certified()));
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;

    let seen = fake.seen(3).await;
    let kinds: Vec<_> = seen.iter().map(|seen| seen.kind).collect();
    let pins: Vec<_> = seen.iter().map(|seen| seen.client_pin).collect();
    assert_eq!(
        kinds,
        [
            Some(HandshakeKind::Full),
            Some(HandshakeKind::Resumed),
            Some(HandshakeKind::Full)
        ]
    );
    assert_eq!(
        pins,
        [Some(first.pin()), Some(first.pin()), Some(second.pin())]
    );
}

/// A `ZoneTls` built under an identity that was then removed connects nowhere.
///
/// Break: no check of the turn of the identity at admission.
#[tokio::test]
async fn a_stale_zone_tls_after_a_removal_fails_with_tls_no_identity() {
    let (fake, pin) = asking().await;
    let clients = XotClients::new(empty());
    clients.show(Some(self_signed(&["a.lab.test"]).certified()));
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[pin], true);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    clients.show(None);
    let gate = open();
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::NoIdentity { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;
}

/// A show of A, paused between the take of its turn and its store, never brings A back after a
/// removal that waited for it: the turn and the key go out in one hold of the lock.
///
/// The second show tells the test that it reached its attempt to take the lock. The short wait
/// after it lets a show that took its turn outside the lock finish first, which is the order that
/// such a break allows. The code that holds the rule passes whatever the wait.
///
/// Break: the turn taken outside the lock of `show`.
#[tokio::test]
async fn a_show_paused_across_a_removal_never_brings_its_key_back() {
    let (fake, pin) = asking().await;
    let clients = XotClients::new(empty());
    let (paused, reached) = (Step::held(), Step::passing());
    clients
        .pauses_for_tests()
        .plan(None, Some(Arc::clone(&paused)));
    clients
        .pauses_for_tests()
        .plan(Some(Arc::clone(&reached)), None);
    let key = self_signed(&["a.lab.test"]).certified();
    let first = {
        let clients = clients.clone();
        std::thread::spawn(move || clients.show(Some(key)))
    };
    paused.wait_reached();
    let second = {
        let clients = clients.clone();
        std::thread::spawn(move || clients.show(None))
    };
    reached.wait_reached();
    std::thread::sleep(Duration::from_millis(50));
    paused.release();
    first.join().unwrap();
    second.join().unwrap();

    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[pin], true);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let gate = open();
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::NoIdentity { .. })),
        "{failed:?}"
    );
}

/// A replace keeps the sessions of a zone that shows no certificate.
///
/// Break: a zone that shows no certificate built again at each turn of the identity.
#[tokio::test]
async fn a_replace_keeps_the_sessions_of_a_zone_that_shows_no_certificate() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let clients = XotClients::new(empty());
    clients.show(Some(self_signed(&["a.lab.test"]).certified()));
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    clients.show(Some(self_signed(&["b.lab.test"]).certified()));
    linked_and_closed(&clients, &mut zone, &policy, &entry).await;
    let kinds: Vec<_> = fake.seen(2).await.iter().map(|seen| seen.kind).collect();
    assert_eq!(
        kinds,
        [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)]
    );
}

/// A `ZoneTls` of pins P, linked for a try that holds pins Q, is built again: the link makes a
/// full handshake and the pins of Q refuse the primary. A session under P never resumes for Q.
///
/// Break: no check of the policy at admission.
#[tokio::test]
async fn a_zone_tls_of_pins_p_linked_with_the_policy_of_q_makes_a_full_handshake_and_fails_with_tls_pin()
 {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let clients = XotClients::new(empty());
    let entry = by_name(NAME, &fake);
    let of_p = zone_policy(&entry, &[leaf.pin()], false);
    let of_q = zone_policy(&entry, &[self_signed(&[NAME]).pin()], false);
    let mut zone = ZoneTls::new(&clients, of_p.clone()).unwrap();
    linked_and_closed(&clients, &mut zone, &of_p, &entry).await;
    linked_and_closed(&clients, &mut zone, &of_p, &entry).await;
    let gate = open();
    let failed = link(&clients, &mut zone, &of_q, &entry, &gate).await;
    assert!(matches!(failed, Err(LinkFailed::Pin { .. })), "{failed:?}");
    let kinds: Vec<_> = fake.seen(3).await.iter().map(|seen| seen.kind).collect();
    assert_eq!(
        kinds[..2],
        [Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)]
    );
    assert_eq!(
        kinds[2], None,
        "the third handshake resumed under the pins of P"
    );
}

/// A refusal left in the cell never shows in a later link: admission clears the cell. The next
/// link fails for another reason, and reads as that reason.
///
/// Break: the cell not cleared at admission.
#[tokio::test]
async fn a_refusal_of_one_link_does_not_show_in_the_next() {
    let leaf = self_signed(&[NAME]);
    let mut setup = Setup::dot(leaf.certified());
    setup.versions = super::fake::TLS12;
    let old = Fake::start(setup).await;
    let clients = XotClients::new(empty());
    let gate = open();
    let entry = by_name(NAME, &old);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    zone.dot_for_tests().seed_for_tests(Refusal::Pin);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Handshake { .. })),
        "{failed:?}"
    );

    let good = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &good);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    zone.dot_for_tests().seed_for_tests(Refusal::Pin);
    assert!(
        link(&clients, &mut zone, &policy, &entry, &gate)
            .await
            .is_ok()
    );
}
