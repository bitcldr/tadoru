//! The conditions `encrypted` and `client_certificate` of a rule, beside `from` and `key`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use dns_proto::{IpNet, KeyPin, Name};

use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn key(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The pin of the octets `fill` 32 times.
fn pin(fill: u8) -> KeyPin {
    KeyPin::new([fill; 32])
}

/// A rule of `from`, `keys`, `encrypted` and `pins`, which the caller writes with one condition at
/// least.
fn rule(from: &[&str], keys: &[&str], encrypted: bool, pins: &[KeyPin]) -> TransferRule {
    TransferRule::with_client_keys(
        from.iter()
            .map(|text| IpNet::parse(text).unwrap())
            .collect(),
        keys.iter().map(|text| key(text)).collect(),
        pins.to_vec(),
    )
    .unwrap()
    .with_encrypted(encrypted)
}

/// A request from `address`, signed by `signed` where it names a key, on `channel`.
fn request(address: &str, signed: Option<&str>, channel: Channel) -> Requester {
    let plain = Requester::new(ip(address));
    let signed = match signed {
        Some(name) => plain.with_key(key(name)),
        None => plain,
    };
    signed.with_channel(channel)
}

fn encrypted(client_key: Option<KeyPin>) -> Channel {
    Channel::Encrypted { client_key }
}

/// Inside a rule every condition must match, the channel included. Each cell is written by hand.
/// The rules: `from` alone, `from` with `encrypted`, `key` with `encrypted`, the three, pin A
/// alone, pin A with `encrypted`, `from` with pin A, `key` with pin A, and all four. The requests,
/// all from inside `from` but the last: plain, plain and signed by K, encrypted with no
/// certificate, the same signed by K, the same signed by another key, pin A, pin A signed by K,
/// pin B signed by K, and pin A signed by K from outside `from`. The denial comes first in each
/// row: no rule with `encrypted` or a pin matches a plain request, signed or not.
/// Breaks: `encrypted` dropped from `allows`; a pin that matches any client key; a pin that
/// matches a plain request; the key OR the channel; a channel that skips the key; `from` OR the
/// rest.
#[test]
fn each_condition_of_a_rule_must_match_the_channel_included() {
    let a = pin(0xa1);
    let b = pin(0xb2);
    let inside = "10.0.0.1";
    let outside = "192.0.2.1";
    let requests = [
        request(inside, None, Channel::Plain),
        request(inside, Some("k.example"), Channel::Plain),
        request(inside, None, encrypted(None)),
        request(inside, Some("k.example"), encrypted(None)),
        request(inside, Some("other.example"), encrypted(None)),
        request(inside, None, encrypted(Some(a))),
        request(inside, Some("k.example"), encrypted(Some(a))),
        request(inside, Some("k.example"), encrypted(Some(b))),
        request(outside, Some("k.example"), encrypted(Some(a))),
    ];
    let from = &["10.0.0.0/8"][..];
    let k = &["k.example"][..];
    let cases: [(&str, TransferRule, [bool; 9]); 10] = [
        (
            "from",
            rule(from, &[], false, &[]),
            [true, true, true, true, true, true, true, true, false],
        ),
        (
            "from + encrypted",
            rule(from, &[], true, &[]),
            [false, false, true, true, true, true, true, true, false],
        ),
        (
            "key + encrypted",
            rule(&[], k, true, &[]),
            [false, false, false, true, false, false, true, true, true],
        ),
        (
            "from + key + encrypted",
            rule(from, k, true, &[]),
            [false, false, false, true, false, false, true, true, false],
        ),
        (
            "pin A",
            rule(&[], &[], false, &[a]),
            [false, false, false, false, false, true, true, false, true],
        ),
        (
            "pin A + encrypted",
            rule(&[], &[], true, &[a]),
            [false, false, false, false, false, true, true, false, true],
        ),
        (
            "from + pin A",
            rule(from, &[], false, &[a]),
            [false, false, false, false, false, true, true, false, false],
        ),
        (
            "key + pin A",
            rule(&[], k, false, &[a]),
            [false, false, false, false, false, false, true, false, true],
        ),
        (
            "all four",
            rule(from, k, true, &[a]),
            [false, false, false, false, false, false, true, false, false],
        ),
        (
            "key",
            rule(&[], k, false, &[]),
            [false, true, false, true, false, false, true, true, true],
        ),
    ];
    for (name, rule, expected) in cases {
        for (at, (request, expected)) in requests.iter().zip(expected).enumerate() {
            assert_eq!(rule.allows(request), expected, "rule {name}, request {at}");
        }
    }
}

/// The rules of a zone are OR'd: a plain rule beside an encrypted one lets the plain request in by
/// the plain rule alone. Control: the encrypted rule alone refuses it.
#[test]
fn across_rules_an_encrypted_rule_adds_no_plain_client() {
    let plain = request("10.0.0.1", None, Channel::Plain);
    let only = TransferRules::new(vec![rule(&["10.0.0.0/8"], &[], true, &[])]).unwrap();
    assert!(!only.allows(&plain));
    let both = TransferRules::new(vec![
        rule(&["10.0.0.0/8"], &[], true, &[]),
        rule(&["10.0.0.1"], &[], false, &[]),
    ])
    .unwrap();
    assert!(both.allows(&plain));
    assert!(!both.allows(&request("10.0.0.2", None, Channel::Plain)));
}

/// A rule of no condition, and one of `encrypted` alone, is never built: the second would allow
/// every client over TLS or QUIC. A rule of pins alone is. Eight pins are a rule, nine are not.
/// Breaks: `with_client_keys` that does not count the pins as a condition; a bound of 9.
#[test]
fn a_rule_of_encrypted_alone_is_never_built_and_pins_take_eight() {
    assert_eq!(
        TransferRule::with_client_keys(Vec::new(), Vec::new(), Vec::new()),
        None
    );
    // `with_encrypted` takes a rule, so nothing builds `encrypted` alone.
    let alone = TransferRule::with_client_keys(Vec::new(), Vec::new(), vec![pin(1)]).unwrap();
    assert_eq!(alone.client_keys(), [pin(1)]);
    assert!(alone.encrypted_only());
    assert!(!alone.encrypted());
    let eight: Vec<KeyPin> = (0..8).map(pin).collect();
    let nine: Vec<KeyPin> = (0..9).map(pin).collect();
    assert_eq!(
        TransferRule::with_client_keys(Vec::new(), Vec::new(), eight.clone())
            .unwrap()
            .client_keys(),
        eight.as_slice()
    );
    assert_eq!(
        TransferRule::with_client_keys(Vec::new(), Vec::new(), nine),
        None
    );
    // `with_keys` builds a rule that needs no channel, and `with_encrypted(true)` one that does.
    let plain = TransferRule::with_keys(Vec::new(), vec![key("k.example")]).unwrap();
    assert!(!plain.encrypted_only());
    assert!(plain.with_encrypted(true).encrypted_only());
}

/// `reach`, the reach of an address for the warnings of NOTIFY, judges `from` alone: the key, the
/// channel and the pins count as able to match. A rule of `encrypted` with `from` reaches inside
/// its `from` and nowhere else, and a rule of pins alone reaches every address. Control: a plain
/// rule of the same `from`. Break: `reaches` that leaves out a rule that needs an encrypted
/// channel.
#[test]
fn an_encrypted_rule_reaches_its_from_and_a_rule_of_pins_every_address() {
    let encrypted_from =
        TransferRules::new(vec![rule(&["10.0.0.0/8"], &["k.example"], true, &[])]).unwrap();
    assert!(encrypted_from.reach(ip("10.1.2.3")));
    assert!(!encrypted_from.reach(ip("192.0.2.1")));
    let plain_from = TransferRules::new(vec![rule(&["10.0.0.0/8"], &[], false, &[])]).unwrap();
    assert!(plain_from.reach(ip("10.1.2.3")));
    assert!(!plain_from.reach(ip("192.0.2.1")));
    let pins = TransferRules::new(vec![rule(&[], &[], false, &[pin(7)])]).unwrap();
    assert!(pins.reach(ip("192.0.2.1")));
    assert!(pins.reach(ip("2001:db8::1")));
}

/// Each builder of a requester changes its own field alone: `with_key` keeps the channel, and
/// `with_channel` keeps the address and the key. A new requester is plain. Breaks: `with_key` that
/// resets the channel; `with_channel` that drops the key.
#[test]
fn each_builder_of_a_requester_keeps_the_other_fields() {
    let plain = Requester::new(ip("::ffff:192.0.2.1"));
    assert_eq!(plain.channel(), Channel::Plain);
    let on = plain.with_channel(encrypted(Some(pin(3))));
    assert_eq!(on.address(), ip("192.0.2.1"));
    assert_eq!(on.key(), None);
    let signed = on.with_key(key("k.example"));
    assert_eq!(signed.channel(), encrypted(Some(pin(3))));
    assert_eq!(signed.key(), Some(&key("k.example")));
    let moved = signed.with_channel(Channel::Plain);
    assert_eq!(moved.key(), Some(&key("k.example")));
    assert_eq!(moved.address(), ip("192.0.2.1"));
    assert_eq!(moved.channel(), Channel::Plain);
}

/// The footprint of the rules counts their pins: eight pins hold at least 256 octets on the heap,
/// 8 times 32. Break: `heap_bound` that leaves out `client_keys`.
#[test]
fn the_heap_bound_of_the_rules_counts_their_pins() {
    let networks = rule(&["10.0.0.0/8"], &[], false, &[]);
    let with_pins = rule(
        &["10.0.0.0/8"],
        &[],
        false,
        &(0..8).map(pin).collect::<Vec<_>>(),
    );
    let bare = TransferRules::new(vec![networks]).unwrap().heap_bound();
    let pinned = TransferRules::new(vec![with_pins]).unwrap().heap_bound();
    assert!(pinned >= bare + 256, "{bare} and {pinned}");
}

/// The rules of `[[update.forward]]` never ask for a channel: an update has none that they judge,
/// so `UpdateForward::new` refuses a rule with `encrypted` or a pin. Control: the same rule without
/// it is taken. Break: `new` that takes a rule that needs an encrypted channel.
#[test]
fn a_forward_refuses_a_rule_that_needs_an_encrypted_channel() {
    let plain = rule(&["10.0.0.0/8"], &["k.example"], false, &[]);
    assert!(UpdateForward::new(vec![plain.clone()]).is_some());
    assert_eq!(
        UpdateForward::new(vec![plain.clone().with_encrypted(true)]),
        None
    );
    assert_eq!(
        UpdateForward::new(vec![rule(
            &["10.0.0.0/8"],
            &["k.example"],
            false,
            &[pin(1)]
        )]),
        None
    );
}
