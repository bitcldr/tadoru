//! The condition `key` of a rule of updates: the sender with its key and its way, the AND inside a
//! rule and the OR of rules, the SOA and the NS set at the apex, and the cap of rules with `key`.
//! The denials come first, each beside the sender that passes.

use super::*;
use crate::{NamePattern, Sender, Transport, UpdatePolicy, UpdateRule, UpdateTypes};
use dns_proto::IpNet;

/// The key of the rules of these tests, and a second key that no rule names.
const KEY: &str = "up.home.arpa.";
const OTHER: &str = "other.home.arpa.";

fn key(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A rule of `from` (none where empty), of the keys `keys`, of `names` and of `types`, with `udp`.
fn rule(from: &[&str], keys: &[&str], names: &[&str], types: UpdateTypes, udp: bool) -> UpdateRule {
    UpdateRule::with_keys(
        from.iter().map(|net| IpNet::parse(net).unwrap()).collect(),
        keys.iter().map(|text| key(text)).collect(),
        names
            .iter()
            .map(|text| NamePattern::parse(text).unwrap())
            .collect(),
        types,
        udp,
    )
    .unwrap()
}

fn only(types: &[RecordType]) -> UpdateTypes {
    UpdateTypes::Only(types.to_vec())
}

/// The zone of these tests under `rules`.
fn under(rules: Vec<UpdateRule>) -> Zone {
    zone().with_policy(UpdatePolicy::new(rules))
}

/// The sender at `address`, `way`, signed by `signer` where given.
fn sender(address: &str, way: Transport, signer: Option<&str>) -> Sender {
    let sender = Sender::new(address.parse().unwrap(), way);
    match signer {
        Some(name) => sender.with_key(key(name)),
        None => sender,
    }
}

/// Whether `zone` lets `sender` make the update of `updates`.
fn allows(zone: &Zone, updates: &[Vec<u8>], sender: &Sender) -> bool {
    let bytes = message(&[], updates);
    let update = Update::parse(&bytes).unwrap();
    zone.allows(&update, sender)
}

/// An add of an A record at `owner`.
fn add(owner: &str) -> Vec<Vec<u8>> {
    vec![data(owner, IN, 300, a(9))]
}

/// A rule of the key alone takes no unsigned sender, over a stream or over UDP, and no sender of
/// another key. The control: the key itself, over both. Break: a rule with `key` matches a sender
/// with no key, or a sender of any key.
#[test]
fn a_rule_of_a_key_takes_its_key_alone() {
    let zone = under(vec![rule(
        &[],
        &[KEY],
        &["*.home.arpa"],
        only(&[RecordType::A]),
        true,
    )]);
    for way in [Transport::Stream, Transport::Udp] {
        assert!(
            !allows(&zone, &add("laptop"), &sender("192.0.2.9", way, None)),
            "{way:?}"
        );
        let other = sender("192.0.2.9", way, Some(OTHER));
        assert!(!allows(&zone, &add("laptop"), &other), "{way:?}");
        let ours = sender("192.0.2.9", way, Some("UP.home.ARPA."));
        assert!(allows(&zone, &add("laptop"), &ours), "{way:?}");
    }
}

/// Inside a rule every condition must match, and across rules one is enough. A rule of two keys
/// takes each. The key from an address outside `from` is refused, and the same key inside it
/// passes. A rule of an address alone still takes an unsigned sender. Break: the conditions of one
/// rule read as OR.
#[test]
fn every_condition_of_a_rule_and_one_rule_of_many() {
    let zone = under(vec![
        rule(
            &["192.0.2.0/28"],
            &[KEY, OTHER],
            &["*.home.arpa"],
            only(&[RecordType::A]),
            false,
        ),
        rule(
            &["198.51.100.7"],
            &[],
            &["printer.home.arpa"],
            only(&[RecordType::A]),
            false,
        ),
    ]);
    let stream = Transport::Stream;
    assert!(!allows(
        &zone,
        &add("laptop"),
        &sender("203.0.113.1", stream, Some(KEY))
    ));
    assert!(!allows(
        &zone,
        &add("laptop"),
        &sender("192.0.2.1", stream, None)
    ));
    assert!(allows(
        &zone,
        &add("laptop"),
        &sender("192.0.2.1", stream, Some(KEY))
    ));
    assert!(allows(
        &zone,
        &add("laptop"),
        &sender("192.0.2.1", stream, Some(OTHER))
    ));
    assert!(allows(
        &zone,
        &add("printer"),
        &sender("198.51.100.7", stream, None)
    ));
    assert!(!allows(
        &zone,
        &add("laptop"),
        &sender("198.51.100.7", stream, None)
    ));
}

/// The SOA and the NS set at the apex: a rule of the key with `*` covers an add of the SOA, and an
/// add and a delete of an NS record. A rule of the key of type A covers none of them. A signed
/// sender that a rule by address of `*` also matches still cannot change the NS set by that rule.
/// Breaks: the check of the apex reads the key of the sender, or a rule of a key covers the apex
/// whatever its types.
#[test]
fn the_apex_is_open_to_a_rule_of_a_key_by_its_types() {
    let ns3 = data("@", IN, 300, RData::Ns(at("ns3")));
    let gone = data("@", NONE, 0, RData::Ns(at("ns2")));
    let soa = data("@", IN, 300, soa_of(9));
    let signed = sender("192.0.2.9", Transport::Stream, Some(KEY));
    let every = under(vec![rule(
        &[],
        &[KEY],
        &["home.arpa"],
        UpdateTypes::Every,
        true,
    )]);
    for change in [&ns3, &gone, &soa] {
        assert!(allows(&every, std::slice::from_ref(change), &signed));
    }
    let of_a = under(vec![rule(
        &[],
        &[KEY],
        &["home.arpa"],
        only(&[RecordType::A]),
        true,
    )]);
    for change in [&ns3, &gone, &soa] {
        assert!(!allows(&of_a, std::slice::from_ref(change), &signed));
    }
    let both = under(vec![
        rule(
            &["192.0.2.0/24"],
            &[],
            &["home.arpa"],
            UpdateTypes::Every,
            true,
        ),
        rule(&[], &[KEY], &["home.arpa"], only(&[RecordType::A]), true),
    ]);
    assert!(!allows(&both, std::slice::from_ref(&ns3), &signed));
    assert!(!allows(&both, std::slice::from_ref(&soa), &signed));
    assert!(allows(
        &both,
        &[data(
            "@",
            IN,
            300,
            RData::Txt(dns_proto::TxtData::new(b"\x01t").unwrap())
        )],
        &signed
    ));
}

/// The way: a rule by address that takes UDP takes no relayed datagram, whose address is a claim.
/// A rule of a key that takes UDP takes it, and one with `udp = false` takes neither UDP nor a
/// relayed datagram. A relayed sender with no key matches nothing. Break: a relayed datagram reads
/// as UDP.
#[test]
fn a_relayed_datagram_meets_the_rules_of_a_key_alone() {
    let by_address = under(vec![rule(
        &["192.0.2.9"],
        &[],
        &["*.home.arpa"],
        UpdateTypes::Every,
        true,
    )]);
    assert!(allows(
        &by_address,
        &add("a"),
        &sender("192.0.2.9", Transport::Udp, None)
    ));
    assert!(!allows(
        &by_address,
        &add("a"),
        &sender("192.0.2.9", Transport::Relayed, None)
    ));
    let signed_relay = sender("192.0.2.9", Transport::Relayed, Some(KEY));
    assert!(!allows(&by_address, &add("a"), &signed_relay));
    let keyed = under(vec![rule(
        &["192.0.2.9"],
        &[KEY],
        &["*.home.arpa"],
        UpdateTypes::Every,
        true,
    )]);
    assert!(allows(&keyed, &add("a"), &signed_relay));
    assert!(!allows(
        &keyed,
        &add("a"),
        &sender("192.0.2.9", Transport::Relayed, None)
    ));
    let tcp_only = under(vec![rule(
        &[],
        &[KEY],
        &["*.home.arpa"],
        UpdateTypes::Every,
        false,
    )]);
    for way in [Transport::Udp, Transport::Relayed] {
        assert!(
            !allows(&tcp_only, &add("a"), &sender("192.0.2.9", way, Some(KEY))),
            "{way:?}"
        );
    }
    assert!(allows(
        &tcp_only,
        &add("a"),
        &sender("192.0.2.9", Transport::Stream, Some(KEY))
    ));
}

/// A rule names a sender where its `from` and its `key` match, whatever its `udp`: an unsigned
/// sender inside the `from` of a rule of a key is not named, and the signed one is. A relayed
/// sender is named by a rule of a key alone. Break: a sender named by its address alone.
#[test]
fn a_rule_names_a_sender_by_all_its_conditions() {
    let policy = UpdatePolicy::new(vec![
        rule(
            &["192.0.2.0/24"],
            &[KEY],
            &["*.home.arpa"],
            UpdateTypes::Every,
            false,
        ),
        rule(
            &["198.51.100.0/24"],
            &[],
            &["*.home.arpa"],
            UpdateTypes::Every,
            false,
        ),
    ])
    .unwrap();
    assert!(!policy.names_sender(&sender("192.0.2.9", Transport::Udp, None)));
    assert!(!policy.names_sender(&sender("192.0.2.9", Transport::Udp, Some(OTHER))));
    assert!(policy.names_sender(&sender("192.0.2.9", Transport::Udp, Some(KEY))));
    assert!(policy.names_sender(&sender("198.51.100.1", Transport::Stream, None)));
    assert!(!policy.names_sender(&sender("198.51.100.1", Transport::Relayed, Some(KEY))));
    assert!(policy.names_sender(&sender("192.0.2.9", Transport::Relayed, Some(KEY))));
}

/// A rule names `from`, `key` or both, one name at least and 8 keys at most. A policy holds 16
/// rules with `key` at most, beside any count of rules without. Break: the cap counts every rule.
#[test]
fn a_rule_and_a_policy_of_keys_have_their_bounds() {
    let names = vec![NamePattern::parse("*.home.arpa").unwrap()];
    let keys = |count: usize| -> Vec<Name<'static>> {
        (0..count)
            .map(|n| key(&format!("k{n}.home.arpa")))
            .collect()
    };
    let with = |networks: Vec<IpNet>, keys: Vec<Name<'static>>, names: Vec<NamePattern>| {
        UpdateRule::with_keys(networks, keys, names, UpdateTypes::Every, false)
    };
    assert!(
        with(Vec::new(), Vec::new(), names.clone()).is_none(),
        "no condition"
    );
    assert!(with(Vec::new(), keys(1), Vec::new()).is_none(), "no name");
    assert!(
        with(Vec::new(), keys(9), names.clone()).is_none(),
        "nine keys"
    );
    assert!(
        with(Vec::new(), keys(8), names.clone()).is_some(),
        "eight keys"
    );
    let keyed = with(Vec::new(), keys(1), names.clone()).unwrap();
    let plain = UpdateRule::new(
        vec![IpNet::parse("192.0.2.1").unwrap()],
        names,
        UpdateTypes::Every,
        false,
    )
    .unwrap();
    assert!(
        UpdatePolicy::new(vec![keyed.clone(); 17]).is_none(),
        "17 rules of a key"
    );
    assert!(
        UpdatePolicy::new(vec![keyed.clone(); 16]).is_some(),
        "16 rules of a key"
    );
    let mut mixed = vec![plain; 17];
    mixed.extend(vec![keyed; 16]);
    assert!(
        UpdatePolicy::new(mixed).is_some(),
        "17 rules without a key beside 16"
    );
}
