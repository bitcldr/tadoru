#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::{Class, IpNet, Name, RData, Record, Ttl, Update};

use super::*;
use crate::{Overrides, SerialScheme, Zone, ZoneId};

const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                    ns IN A 192.0.2.1\n";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

fn who(text: &str) -> Requester {
    Requester::new(ip(text))
}

fn rule(from: &[&str]) -> TransferRule {
    TransferRule::new(from.iter().map(|text| net(text)).collect()).unwrap()
}

fn rules(each: &[&[&str]]) -> TransferRules {
    TransferRules::new(each.iter().map(|from| rule(from)).collect()).unwrap()
}

/// A zone at `home.arpa` of [`HEAD`] and `body`.
fn zone(body: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &format!("{HEAD}{body}"),
    )
    .unwrap()
}

/// An UPDATE of `home.arpa` that adds `added.home.arpa A 192.0.2.99`.
fn adding_one() -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    ];
    Name::from_text("home.arpa").unwrap().write(&mut out);
    out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    Record::new(
        Name::from_text("added.home.arpa").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A("192.0.2.99".parse().unwrap()),
    )
    .write(&mut out)
    .unwrap();
    out
}

/// The zone after [`adding_one`], and the zone that the replay of its change onto `before` gives.
fn updated_and_replayed(before: &Zone) -> (Zone, Zone) {
    let bytes = adding_one();
    let update = Update::parse(&bytes).unwrap();
    let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_791_374_400);
    let applied = before
        .update(&update, SerialScheme::Increment, now)
        .unwrap();
    let transaction = crate::journal::Transaction::change(
        1,
        (before.soa().serial, applied.zone.soa().serial),
        1,
        [0; 16],
        &applied.change,
    )
    .unwrap();
    let replayed = before.replay(&transaction).unwrap();
    (applied.zone, replayed)
}

mod rules {
    use super::*;

    /// A network of `from` that holds the address allows it, whichever network of the list it is.
    /// An address outside every network is refused.
    #[test]
    fn a_rule_allows_an_address_inside_a_network_of_its_from() {
        let rule = rule(&["192.0.2.53", "198.51.100.0/28"]);
        assert!(rule.allows(&who("192.0.2.53")));
        assert!(rule.allows(&who("198.51.100.15")), "the second network");
        assert!(!rule.allows(&who("198.51.100.16")), "past the range");
        assert!(!rule.allows(&who("192.0.2.54")), "beside the address");
    }

    /// One rule of several is enough, and a client that no rule allows is refused.
    #[test]
    fn one_rule_of_several_allows_where_the_others_do_not() {
        let both = rules(&[&["192.0.2.53"], &["198.51.100.0/28"]]);
        assert!(both.allows(&who("192.0.2.53")));
        assert!(both.allows(&who("198.51.100.1")), "the second rule");
        assert!(!both.allows(&who("203.0.113.1")), "neither rule");
        let first = rules(&[&["192.0.2.53"]]);
        assert!(
            !first.allows(&who("198.51.100.1")),
            "without the second rule"
        );
    }

    /// No rule allows nobody, loopback included, whether the list is the default or written empty.
    #[test]
    fn no_rule_allows_nobody_and_an_empty_list_closes_the_zone() {
        for none in [
            TransferRules::default(),
            TransferRules::new(Vec::new()).unwrap(),
        ] {
            for client in ["127.0.0.1", "::1", "192.0.2.53"] {
                assert!(!none.allows(&who(client)), "{client}");
            }
            assert!(none.rules().is_empty());
        }
        assert!(
            rules(&[&["127.0.0.1"]]).allows(&who("127.0.0.1")),
            "the control"
        );
    }

    /// A rule holds 1 to 64 networks, and a list at most 16 rules (ADR-190 point 2).
    #[test]
    fn a_rule_takes_one_to_sixty_four_networks_and_a_list_sixteen_rules() {
        let networks = |count: u8| -> Vec<IpNet> {
            (0..count)
                .map(|last| IpNet::new(IpAddr::from([10, 0, 0, last]), 32).unwrap())
                .collect()
        };
        assert_eq!(TransferRule::new(Vec::new()), None, "no network");
        assert_eq!(
            TransferRule::new(networks(64)).unwrap().networks().len(),
            64
        );
        assert_eq!(TransferRule::new(networks(65)), None, "65 networks");
        let list = |count: usize| vec![rule(&["10.0.0.1"]); count];
        assert_eq!(TransferRules::new(list(16)).unwrap().rules().len(), 16);
        assert_eq!(TransferRules::new(list(17)), None, "17 rules");
    }

    /// An IPv4 client that a dual-stack socket gives in its IPv6 form is the IPv4 client.
    #[test]
    fn an_ipv4_client_in_its_ipv6_form_is_read_as_ipv4() {
        let mapped = who("::ffff:192.0.2.53");
        assert_eq!(mapped.address(), ip("192.0.2.53"));
        let four = rules(&[&["192.0.2.53"]]);
        assert!(four.allows(&mapped));
        let native = who("2001:db8::53");
        assert_eq!(
            native.address(),
            ip("2001:db8::53"),
            "a native address stays"
        );
        assert!(!four.allows(&native));
        assert!(rules(&[&["2001:db8::53"]]).allows(&native));
    }

    /// A range of one family never allows a client of the other, whatever the numbers say.
    #[test]
    fn a_range_of_one_family_never_allows_a_client_of_the_other() {
        let four = rules(&[&["0.0.0.0/0"]]);
        let six = rules(&[&["::/0"]]);
        assert!(!four.allows(&who("::1")));
        assert!(!six.allows(&who("127.0.0.1")));
        assert!(four.allows(&who("127.0.0.1")));
        assert!(six.allows(&who("::1")));
    }
}

mod overrides {
    use super::*;

    /// `Overrides::new` names no rule, so `[zones]` decides. Rules written empty are a list, which
    /// closes the zone, and not the absence of one.
    #[test]
    fn the_transfer_rules_of_a_zone_toml_are_none_unless_set() {
        let none = Overrides::new(Some(600), None, None);
        assert_eq!(none.transfer(), None);
        let one = rules(&[&["192.0.2.53"]]);
        let set = none.clone().with_transfer(Some(one.clone()));
        assert_eq!(set.transfer(), Some(&one));
        assert_eq!(set.default_ttl(), Some(600), "the other values stay");
        let closed = none.clone().with_transfer(Some(TransferRules::default()));
        assert_eq!(closed.transfer(), Some(&TransferRules::default()));
        assert_eq!(set.with_transfer(None).transfer(), None);
    }

    /// The rules of a zone stay through an update, the replay of its change and a stop, as every
    /// value of its `zone.toml` does. The same steps on a zone with no rules lend it none.
    #[test]
    fn a_zone_keeps_its_transfer_rules_through_an_update_a_replay_and_a_stop() {
        let one = rules(&[&["192.0.2.53"]]);
        let with = zone("").with_overrides(Overrides::default().with_transfer(Some(one.clone())));
        let without = zone("");
        for (start, expected) in [(&with, Some(&one)), (&without, None)] {
            let (updated, replayed) = updated_and_replayed(start);
            assert_eq!(updated.soa().serial, 2, "the update moved the serial");
            assert_eq!(updated.overrides().transfer(), expected, "the update");
            assert_eq!(replayed.overrides().transfer(), expected, "the replay");
            let stopped = start.clone().with_stopped(Arc::from("a test"));
            assert_eq!(stopped.overrides().transfer(), expected, "the stop");
        }
    }

    /// A change of the transfer rules alone makes another zone, so `config`, which compares two
    /// snapshots, sees it.
    #[test]
    fn two_zones_that_differ_in_their_transfer_rules_alone_are_not_equal() {
        let of = |rules: Option<TransferRules>| {
            zone("").with_overrides(Overrides::default().with_transfer(rules))
        };
        let one = rules(&[&["192.0.2.53"]]);
        assert_eq!(of(Some(one.clone())), of(Some(one)));
        assert_ne!(
            of(Some(rules(&[&["192.0.2.53"]]))),
            of(Some(rules(&[&["192.0.2.54"]])))
        );
        assert_ne!(of(None), of(Some(TransferRules::default())));
    }
}
