//! The key that the clients of TLS and QUIC of the refresh task show: a revision and the door show
//! the key of the state that stands for the disk, a replace withdraws it until it ends, and a show
//! never lowers the demand that a publication set. Each test links to a fake primary that asks for
//! a client certificate and records the pin of the one that came.

use std::sync::atomic::Ordering;

use api::transfer_identity::{IdentityAsk, TransferIdentityLook, TransferIdentityRefusal};
use dns_proto::KeyPin;
use front::transfer_identity::TransferIdentity;
use resolver::testing::xot::{Clients, Fake, Setup, self_signed};
use resolver::xot::{LinkFailed, PrimaryPolicy, SharedGate, XotClients, ZoneTls};
use rustls::HandshakeKind;

use super::transfer_identity_settle::{
    Rig, WAIT, empty_store, far, in_force, snapshot, step, until,
};
use super::*;

/// A fake primary that asks for a client certificate and takes a client with none, and the TLS of
/// one zone that pins it and shows the client identity, kept across links.
struct Primary {
    fake: Fake,
    clients: XotClients,
    policy: PrimaryPolicy,
    entry: tadoru_core::EncryptedPrimary,
    zone: ZoneTls,
}

impl Primary {
    fn start(runtime: &tokio::runtime::Runtime, clients: XotClients) -> Self {
        let leaf = self_signed(&["ns1.test"]);
        let mut setup = Setup::dot(leaf.certified());
        setup.clients = Clients::Asked;
        let fake = runtime.block_on(Fake::start(setup));
        let entry = tadoru_core::EncryptedPrimary::parse(&format!(
            "tls://ns1.test:{} (127.0.0.1)",
            fake.address.port()
        ))
        .unwrap();
        let policy = PrimaryPolicy::new(vec![entry.clone()], vec![leaf.pin()], true);
        let zone = ZoneTls::new(&clients, policy.clone()).unwrap();
        Self {
            fake,
            clients,
            policy,
            entry,
            zone,
        }
    }

    /// One link and its close, as a try of the zone makes it.
    fn link(&mut self, runtime: &tokio::runtime::Runtime) -> Result<(), LinkFailed> {
        runtime.block_on(async {
            let gate: SharedGate = Arc::new(|| true);
            let until = tokio::time::Instant::now() + WAIT;
            let link = resolver::UpstreamClient::new()
                .link(
                    &self.clients,
                    &mut self.zone,
                    &self.policy,
                    &self.entry,
                    until,
                    &gate,
                )
                .await?;
            link.close(until).await;
            Ok(())
        })
    }

    /// The pin of the client certificate and the kind of the handshake of the connection of index
    /// `index`, once it ended.
    fn seen(
        &self,
        runtime: &tokio::runtime::Runtime,
        index: usize,
    ) -> (Option<KeyPin>, Option<HandshakeKind>) {
        let seen = runtime.block_on(self.fake.seen(index + 1));
        (seen[index].client_pin, seen[index].kind)
    }

    /// A link that must fail for want of a key, and connect nowhere.
    fn refused(&mut self, runtime: &tokio::runtime::Runtime, what: &str) {
        let accepted = self.fake.accepted();
        let failed = self.link(runtime);
        assert!(
            matches!(failed, Err(LinkFailed::NoIdentity { .. })),
            "{what}: {failed:?}"
        );
        assert_eq!(self.fake.accepted(), accepted, "{what}: a link dialed");
    }
}

/// A primary of `rig` that asks for a client certificate.
fn primary(rig: &Rig) -> Primary {
    Primary::start(&rig.runtime, rig.identity.clients())
}

/// A revision that makes the identity shows it: the next link shows its pin. Break: no show
/// in `prepare` after `ensure` (the link fails `tls-no-identity`).
#[test]
fn a_revision_that_makes_the_identity_shows_it() {
    let rig = Rig::opened();
    let mut primary = primary(&rig);
    primary.refused(&rig.runtime, "before the revision");
    rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, rig.pin());
    assert!(rig.pin().is_some());
}

/// A revision that keeps the identity moves no turn: after two more revisions, the next link
/// of the zone resumes the session of the first. Break: a show at each call, with no compare
/// (a full handshake).
#[test]
fn a_revision_that_keeps_the_identity_moves_no_turn() {
    let rig = Rig::opened();
    let mut primary = primary(&rig);
    rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    primary.link(&rig.runtime).unwrap();
    for _ in 0..2 {
        rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    }
    primary.link(&rig.runtime).unwrap();
    assert_eq!(
        primary.seen(&rig.runtime, 1).1,
        Some(HandshakeKind::Resumed),
        "the second link made a full handshake"
    );
}

/// A replace through the door shows the new key: the next link shows the new pin. A make that
/// the door refuses with `Exists` shows nothing new, so the link after it resumes. Break: no
/// show after the door's `make` (the old pin).
#[test]
fn a_replace_through_the_door_shows_the_new_key() {
    let rig = Rig::opened();
    let mut primary = primary(&rig);
    rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    let first = rig.pin();
    let door = rig.identity.door();
    door.make(IdentityAsk::Replace, far()).unwrap();
    let second = rig.pin();
    assert_ne!(second, first);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, second);
    assert!(matches!(
        door.make(IdentityAsk::Make, far()),
        Err(TransferIdentityRefusal::Exists)
    ));
    primary.link(&rig.runtime).unwrap();
    assert_eq!(
        primary.seen(&rig.runtime, 1).1,
        Some(HandshakeKind::Resumed),
        "a refused make moved the turn"
    );
}

/// A replace that names the pin that the caller saw goes through the door as any other: the next
/// link shows the new pin. One that names the old pin is `Moved` with the pin in force, and the
/// link after it still shows that one. Break: a refused replace leaves the key withdrawn (the
/// link fails `tls-no-identity`).
#[test]
fn a_replace_of_another_identity_keeps_the_key_shown() {
    let rig = Rig::opened();
    let mut primary = primary(&rig);
    rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    let first = rig.pin();
    let door = rig.identity.door();
    door.make(IdentityAsk::ReplaceSeen(first), far()).unwrap();
    let second = rig.pin();
    assert_ne!(second, first);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, second);
    assert_eq!(
        door.make(IdentityAsk::ReplaceSeen(first), far()),
        Err(TransferIdentityRefusal::Moved(second))
    );
    assert_eq!(rig.pin(), second);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 1).0, second);
}

/// A change that does not read back, here a replace on the handle whose commit fails its read,
/// leaves the store not settled. A revision of a kept need then withdraws the key and starts the
/// settle job. While the job is held, a new link fails `tls-no-identity` and dials nothing, and the
/// door's `known` gives `Unasked`, never the old pin. Once the job runs, the link shows the new pin,
/// and `known` names it. Breaks: the show reads `state` (the old pin); `kept` returns on a
/// state of `Ready` that it caches (the old pin, and the job never runs); the door's `known`
/// passes a store that is not settled (`Ready` of the old pin).
#[test]
fn a_replace_that_does_not_read_back_shows_no_key_and_no_old_pin_until_it_settles() {
    let rig = Rig::new(
        |root| in_force(root, true, true),
        |root| TransferIdentity::open(root, &clock::gate(Duration::ZERO)),
    );
    let showing = snapshot(true, true);
    let mut primary = primary(&rig);
    // The revision in force needs the key, and its job made it.
    rig.identity.published(&showing);
    until("the job made the identity", || {
        rig.settled() == 1 && !rig.identity.running()
    });
    rig.identity.prepare(&showing, || {}).unwrap();
    assert_eq!(rig.started(), 1, "a kept need of an identity that stands");
    let old = rig.pin();
    assert!(old.is_some());
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, old);
    rig.handle.fault_the_read_after_the_commit();
    assert!(rig.handle.make(None, true).is_err());
    let (hold, hook) = step();
    *rig.identity.hooks().hold.lock().unwrap() = Some(hook);
    rig.identity.prepare(&showing, || {}).unwrap();
    hold.arrived("the round of the job");
    primary.refused(&rig.runtime, "while the job is held");
    let door = rig.identity.door();
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
    hold.release();
    until("the job settled the store", || rig.settled() == 2);
    let new = match door.known() {
        TransferIdentityLook::Ready(facts) => KeyPin::new(facts.fingerprints.public_key),
        other => panic!(
            "the door names no identity: {other:?} {:?} {} {}",
            rig.handle.seen(),
            rig.rounds(),
            rig.identity.running()
        ),
    };
    assert_ne!(Some(new), old);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 1).0, Some(new));
}

/// A kept need over a store that is held opens it beside the revision that the publication put in
/// force, and tries again by itself: no link dials while the store is held, and once it frees, the job makes the identity and
/// the link shows its pin, with no revision and no door call. Breaks: no show at the end of a
/// round (the link fails); the job runs one round (it never settles).
#[test]
fn the_kept_open_shows_after_it_opens_and_tries_again() {
    let lock = std::sync::OnceLock::new();
    let rig = Rig::new(
        |root| {
            in_force(root, true, true);
            let _ = lock.set(empty_store(root));
        },
        |root| {
            TransferIdentity::unopened_bounded(
                root,
                &clock::gate(Duration::ZERO),
                Duration::from_millis(200),
            )
        },
    );
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock().unwrap();
    let mut primary = primary(&rig);
    let showing = snapshot(true, true);
    rig.identity.published(&showing);
    rig.identity.prepare(&showing, || {}).unwrap();
    until("two rounds failed", || rig.rounds() >= 2);
    primary.refused(&rig.runtime, "while the store is held");
    held.unlock().unwrap();
    until("the job settled the store", || rig.settled() == 1);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, rig.pin());
    assert!(rig.pin().is_some());
}

/// A replace through the door shows no key from before its commit to its end: inside the
/// replace, held right after `current` moved, a new link fails `tls-no-identity`, and a revision of
/// a kept need shows no key either. After the replace, a link shows the new pin. Break: no
/// withdrawal before a replace (the link inside the hook shows the old pin).
#[test]
fn a_replace_shows_no_key_from_before_its_commit_to_its_end() {
    let rig = Rig::new(
        |root| in_force(root, true, true),
        |root| TransferIdentity::open(root, &clock::gate(Duration::ZERO)),
    );
    let showing = snapshot(true, true);
    rig.identity.published(&showing);
    rig.handle.ensure(None).unwrap();
    rig.identity.prepare(&showing, || {}).unwrap();
    let old = rig.pin();
    let mut primary = primary(&rig);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 0).0, old);
    let inside = Arc::new(std::sync::Mutex::new(None::<Result<(), LinkFailed>>));
    let kept = Arc::new(std::sync::Mutex::new(None::<Result<(), LinkFailed>>));
    std::thread::scope(|scope| {
        let (first, second) = (Arc::clone(&inside), Arc::clone(&kept));
        let primary = &mut primary;
        let (rig, showing) = (&rig, &showing);
        // The hook runs on the thread of the replace, with the flock held, so the links of the
        // test run on a thread of their own and the hook waits for them.
        let (inside, hook) = step();
        rig.handle.run_after_the_commit(hook);
        let links = scope.spawn(move || {
            inside.arrived("the commit of the replace");
            *first.lock().unwrap() = Some(primary.link(&rig.runtime));
            rig.identity.prepare(showing, || {}).unwrap();
            *second.lock().unwrap() = Some(primary.link(&rig.runtime));
            inside.release();
        });
        rig.identity
            .door()
            .make(IdentityAsk::Replace, far())
            .unwrap();
        links.join().unwrap();
    });
    for (what, link) in [("inside the replace", &inside), ("after a revision", &kept)] {
        let link = link.lock().unwrap().take();
        assert!(
            matches!(link, Some(Err(LinkFailed::NoIdentity { .. }))),
            "{what}: {link:?}"
        );
    }
    let new = rig.pin();
    assert_ne!(new, old);
    primary.link(&rig.runtime).unwrap();
    assert_eq!(primary.seen(&rig.runtime, 1).0, new);
}

/// Only a publication says whether a zone needs the identity. `Reload::commit` publishes the
/// demand of its snapshot before `Live` swaps it, so a round of the job that fails and shows, while
/// `live` still holds a snapshot with no need, does not lower the demand: the job goes on until the
/// store frees, and settles. Break: the show asks with the need of `live` (the job ends).
#[test]
fn a_show_on_the_old_snapshot_does_not_lower_the_demand_of_a_publication() {
    let lock = std::sync::OnceLock::new();
    let live = Arc::new(settings::Live::new(snapshot(false, true)));
    let rig = Rig::with_live(
        |root| {
            let _ = lock.set(empty_store(root));
        },
        |root| {
            TransferIdentity::unopened_bounded(
                root,
                &clock::gate(Duration::ZERO),
                Duration::from_millis(100),
            )
        },
        Some(live),
    );
    let identity = &rig.identity;
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock().unwrap();
    identity.published(&snapshot(true, true));
    until("three rounds failed and showed", || {
        identity.hooks().rounds.load(Ordering::SeqCst) >= 3
    });
    assert!(identity.running(), "the job ended on the old snapshot");
    assert!(identity.wanted());
    held.unlock().unwrap();
    until("the job settled the store", || {
        identity.hooks().settled.load(Ordering::SeqCst) == 1
    });
}
