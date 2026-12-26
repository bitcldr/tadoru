//! A zone with a policy and no signed form: it answers nothing, and it still takes a replay and a
//! signature.

use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::{Class, Name, RData, Record, RecordType, Serial, Ttl};

use crate::journal::Transaction;
use crate::signed_file::Denial;
use crate::{
    Change, NotSwept, Overrides, PolicyAlgorithm, ReplayError, SerialScheme, Served, SigningPolicy,
    Zone, ZoneId, Zones,
};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn primary() -> Zone {
    Zone::read(
        ZoneId::new("example-test").unwrap(),
        name("example.test"),
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap()
}

fn asks() -> Overrides {
    Overrides::default().with_signing(Some(SigningPolicy::new(
        PolicyAlgorithm::Ed25519,
        Denial::Nsec,
        30,
        false,
    )))
}

fn waiting() -> Zone {
    primary().with_overrides(asks())
}

/// The change that adds `www` and moves the serial from 7 to 8.
fn change() -> Transaction {
    let www = Record::new(
        name("www.example.test"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A("192.0.2.80".parse().unwrap()),
    );
    let before = primary();
    let soa = before
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap();
    let mut next = soa.clone();
    let RData::Soa(fields) = &mut next.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(8);
    let change = Change {
        removed: vec![soa.clone()],
        added: vec![next, www],
        ..Change::default()
    };
    let serials = (Serial::new(7), Serial::new(8));
    Transaction::change(1, serials, 0, [0; 16], &change).unwrap()
}

/// A zone that waits is stopped for every reader but a replay and a signature, and it keeps its
/// records. A stop that a caller set wins, and it stays the reason.
/// Break: `stopped()` with no look at the policy.
#[test]
fn a_zone_that_asks_for_a_signature_and_has_none_is_stopped() {
    assert_eq!(primary().stopped(), None);
    let zone = waiting();
    assert_eq!(zone.stopped(), Some("waits-for-signature"));
    assert_eq!(zone.explicit_stop(), None);
    assert_eq!(zone.records(), primary().records());
    let stopped = zone.with_stopped(Arc::from("replay"));
    assert_eq!(stopped.stopped(), Some("replay"));
    assert_eq!(stopped.explicit_stop(), Some("replay"));
}

/// No route through a set reads the source of a zone that waits: a chain through it does not
/// leave, and the zone is in no chain.
/// Break: `exit` or `zones_on_chain` with the field in place of `stopped()`.
#[test]
fn a_chain_reads_a_zone_that_waits_as_stopped() {
    let served = Zones::new(vec![primary()], Served::Upstream).unwrap();
    let waits = Zones::new(vec![waiting()], Served::Upstream).unwrap();
    let ns = name("ns.example.test");
    assert_eq!(served.zones_on_chain(&ns).len(), 1);
    assert_eq!(waits.zones_on_chain(&ns).len(), 0);
    assert_eq!(waits.exit(&ns), None);
    assert_eq!(waits.exit_by_route(&ns, |_| true), None);
}

/// A replay runs on a zone that waits, and a stop that a caller set still refuses it.
/// Break: `takes_transactions` with `stopped()`, or with no check of the stop.
#[test]
fn a_replay_runs_on_a_zone_that_waits_and_not_on_a_stopped_one() {
    let after = waiting().replay(&change()).unwrap();
    assert_eq!(after.soa().serial, Serial::new(8));
    assert_eq!(after.stopped(), Some("waits-for-signature"));
    assert_eq!(after.records(), primary().records() + 1);
    let stopped = waiting().with_stopped(Arc::from("replay"));
    assert!(matches!(
        stopped.replay(&change()),
        Err(ReplayError::Stopped { reason, .. }) if reason == "replay"
    ));
}

/// No sweep of expired records changes a zone that waits.
/// Break: `remove_expired` with the field in place of `stopped()`.
#[test]
fn no_sweep_changes_a_zone_that_waits() {
    let mut zone = waiting();
    zone.record_expiry = true;
    assert_eq!(
        zone.remove_expired(
            crate::Expiry::new(crate::Expiry::MAX).unwrap(),
            SerialScheme::Increment,
            SystemTime::UNIX_EPOCH
        )
        .unwrap_err(),
        NotSwept::Stopped
    );
}

/// The estimate of the memory counts the policy, and the two policies of one zone differ by each
/// value.
#[test]
fn the_policy_counts_and_compares() {
    assert!(waiting().footprint() > primary().footprint());
    let policy = |algorithm, denial, days| {
        Overrides::default().with_signing(Some(SigningPolicy::new(algorithm, denial, days, false)))
    };
    assert_eq!(asks(), policy(PolicyAlgorithm::Ed25519, Denial::Nsec, 30));
    for other in [
        policy(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 30),
        policy(PolicyAlgorithm::Ed25519, Denial::Nsec3, 30),
        policy(PolicyAlgorithm::Ed25519, Denial::Nsec, 31),
        Overrides::default(),
    ] {
        assert_ne!(asks(), other);
    }
}
