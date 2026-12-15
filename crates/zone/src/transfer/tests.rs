#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use dns_proto::{Class, IpNet, Name, RData, Record, RecordType, Ttl, Update};

use super::*;
use crate::{Overrides, SerialScheme, Served, Zone, ZoneId, Zones};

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
    zone_at("home-arpa", "home.arpa", body)
}

/// A zone of `id` at `apex` of [`HEAD`] and `body`.
fn zone_at(id: &str, apex: &str, body: &str) -> Zone {
    Zone::read(
        ZoneId::new(id).unwrap(),
        Name::from_text(apex).unwrap(),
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

    /// A rule holds 1 to 64 networks, and a list at most 16 rules.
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

    /// A key name, as the check of the file gives it.
    fn key(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// A rule of `from` and `keys`.
    fn keyed(from: &[&str], keys: &[&str]) -> TransferRule {
        TransferRule::with_keys(
            from.iter().map(|text| net(text)).collect(),
            keys.iter().map(|text| key(text)).collect(),
        )
        .unwrap()
    }

    /// `who` signed by the key `name`.
    fn signed(address: &str, name: &str) -> Requester {
        who(address).with_key(key(name))
    }

    /// The denial first: an unsigned request never matches a rule with `key`, with `from` or not,
    /// and from inside its `from`. Break: `allows` skips the key condition of a requester with no
    /// key.
    #[test]
    fn an_unsigned_request_never_matches_a_rule_with_a_key() {
        let alone = keyed(&[], &["xfr.example.com"]);
        let both = keyed(&["192.0.2.0/24"], &["xfr.example.com"]);
        assert!(!alone.allows(&who("192.0.2.53")), "a key alone");
        assert!(!both.allows(&who("192.0.2.53")), "inside the from");
        assert!(
            alone.allows(&signed("192.0.2.53", "xfr.example.com")),
            "the control"
        );
    }

    /// A request of another key is refused, and the key of the rule in another case matches. Break:
    /// a compare of the exact case, or any key taken as a match.
    #[test]
    fn a_request_of_another_key_is_refused_and_the_case_does_not_count() {
        let rule = keyed(&[], &["xfr.example.com", "backup.example.com"]);
        assert!(!rule.allows(&signed("192.0.2.53", "other.example.com")));
        assert!(
            !rule.allows(&signed("192.0.2.53", "example.com")),
            "a suffix"
        );
        assert!(
            rule.allows(&signed("192.0.2.53", "XFR.Example.COM")),
            "another case"
        );
        assert!(
            rule.allows(&signed("2001:db8::1", "backup.example.com")),
            "the second key"
        );
    }

    /// Inside one rule, both conditions must match: the right key from outside `from` is refused,
    /// and so is the right address with no key or another key. A signed request matches a rule of
    /// `from` alone. Break: `allows` as an OR of the two conditions.
    #[test]
    fn inside_a_rule_every_condition_must_match() {
        let rule = keyed(&["198.51.100.0/28"], &["xfr.example.com"]);
        assert!(
            !rule.allows(&signed("198.51.100.16", "xfr.example.com")),
            "outside the from"
        );
        assert!(!rule.allows(&who("198.51.100.1")), "no key");
        assert!(
            !rule.allows(&signed("198.51.100.1", "other.example.com")),
            "another key"
        );
        assert!(
            rule.allows(&signed("198.51.100.1", "xfr.example.com")),
            "both"
        );
        let from = super::rule(&["198.51.100.0/28"]);
        assert!(
            from.allows(&signed("198.51.100.1", "any.example.com")),
            "a rule of from alone"
        );
    }

    /// Across rules one is enough: a rule of a key and a rule of an address each allow their own
    /// client. Break: the rules read as one rule, or the first rule alone.
    #[test]
    fn across_rules_one_rule_of_a_key_or_of_an_address_is_enough() {
        let rules = TransferRules::new(vec![
            super::rule(&["192.0.2.53"]),
            keyed(&[], &["xfr.example.com"]),
        ])
        .unwrap();
        assert!(rules.allows(&who("192.0.2.53")), "the address");
        assert!(
            rules.allows(&signed("203.0.113.9", "xfr.example.com")),
            "the key"
        );
        assert!(!rules.allows(&who("203.0.113.9")), "neither");
        assert!(
            !rules.allows(&signed("203.0.113.9", "other.example.com")),
            "another key"
        );
    }

    /// A rule with no condition would allow every client, so it is never built, and the bounds of
    /// a rule hold. Break: the constructor takes a rule of neither condition.
    #[test]
    fn a_rule_of_no_condition_is_never_built() {
        assert_eq!(TransferRule::with_keys(Vec::new(), Vec::new()), None);
        let keys = |count: usize| -> Vec<Name<'static>> {
            (0..count).map(|n| key(&format!("k{n}.example"))).collect()
        };
        assert_eq!(
            TransferRule::with_keys(Vec::new(), keys(8))
                .unwrap()
                .keys()
                .len(),
            8
        );
        assert_eq!(TransferRule::with_keys(Vec::new(), keys(9)), None, "9 keys");
        let networks: Vec<IpNet> = (0..65u8)
            .map(|last| IpNet::new(IpAddr::from([10, 0, 0, last]), 32).unwrap())
            .collect();
        assert_eq!(
            TransferRule::with_keys(networks, keys(1)),
            None,
            "65 networks"
        );
    }

    /// A rule reaches an address that its `from` holds, whatever its key, and every address where
    /// it has no `from`. For the warnings of NOTIFY.
    #[test]
    fn a_rule_reaches_its_from_or_every_address() {
        let rules =
            TransferRules::new(vec![keyed(&["192.0.2.0/24"], &["xfr.example.com"])]).unwrap();
        assert!(rules.reach(ip("192.0.2.53")));
        assert!(!rules.reach(ip("198.51.100.1")));
        let any = TransferRules::new(vec![keyed(&[], &["xfr.example.com"])]).unwrap();
        assert!(any.reach(ip("198.51.100.1")));
        assert!(any.reach(ip("::ffff:198.51.100.1")));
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

/// The rules of a transfer, shared with the fuzz target `zone_read` and `tests/regressions.rs`.
#[path = "../../tests/support/transfer_rules.rs"]
mod transfer_rules;

mod order {
    use super::*;
    use crate::testing::Draw;

    /// A zone of every part that a transfer sends or leaves out: owners in two cases, a wildcard,
    /// a DNAME, a cut with its DS and its glue, a cut whose server sits below the first (sibling
    /// glue), a record turned off, an ANAME and a record with a time.
    const BODY: &str = "Www IN A 192.0.2.10\nwww IN A 192.0.2.11\n@ IN MX 10 mail\n\
                        mail IN A 192.0.2.25\n@ IN TXT \"v=spf1 -all\"\n*.w IN TXT \"any\"\n\
                        old IN DNAME elsewhere.example.\n\
                        kids IN NS ns.kids\n\
                        kids IN DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118\n\
                        ns.kids IN A 192.168.2.2\nns.kids IN AAAA 2001:db8::2\n\
                        lab IN NS ns.kids\n\
                        ;off gone IN A 198.51.100.1\n\
                        edge IN ANAME lb.example.net.\n\
                        t IN A 192.0.2.7 ;refreshed=2026-10-21T12:00:00Z\n";

    fn order(zone: &Zone) -> Vec<&Record<'static>> {
        zone.transfer_order().collect()
    }

    fn broken(zone: &Zone) -> Option<String> {
        let holds: Vec<&Record<'static>> = zone.holds().collect();
        transfer_rules::broken(&order(zone), &holds, &zone.transferable())
    }

    fn named<'z>(order: &[&'z Record<'static>], owner: &str) -> Vec<&'z Record<'static>> {
        let owner = Name::from_text(owner).unwrap();
        order
            .iter()
            .copied()
            .filter(|record| record.name == owner)
            .collect()
    }

    /// The SOA that the zone holds opens and closes the transfer, as the file wrote its owner, and
    /// sits nowhere else. A zone of the SOA, the NS and its address alone gives four records.
    #[test]
    fn a_transfer_opens_and_closes_with_the_soa_of_the_apex_and_holds_it_nowhere_else() {
        let full = zone(BODY);
        let sent = order(&full);
        let soa = full
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap();
        assert!(std::ptr::eq(sent[0], soa) && std::ptr::eq(sent[sent.len() - 1], soa));
        assert_eq!(broken(&full), None);
        let between = sent[1..sent.len() - 1].iter();
        assert_eq!(
            between
                .filter(|r| r.record_type() == RecordType::SOA)
                .count(),
            0
        );

        let small = zone("");
        let types: Vec<RecordType> = order(&small).iter().map(|r| r.record_type()).collect();
        assert_eq!(
            types.len(),
            4,
            "the SOA, the NS, the address of ns, the SOA"
        );
        assert_eq!((types[0], types[3]), (RecordType::SOA, RecordType::SOA));

        let written = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            "$TTL 300\nHome.Arpa. IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n",
        )
        .unwrap();
        let first = order(&written)[0];
        assert_eq!(
            first.name.wire(),
            b"\x04Home\x04Arpa\x00",
            "the owner as written"
        );
    }

    /// Each record of `holds` goes once: the NS and DS of a cut, each glue record, and the glue
    /// that a second cut names below the first. A zone without the cuts sends five fewer.
    #[test]
    fn a_transfer_holds_every_record_of_holds_once() {
        let full = zone(BODY);
        let sent = order(&full);
        assert_eq!(sent.len(), full.holds().count() + 1);
        assert_eq!(named(&sent, "kids.home.arpa").len(), 2, "the NS and the DS");
        assert_eq!(named(&sent, "lab.home.arpa").len(), 1, "the NS");
        assert_eq!(
            named(&sent, "ns.kids.home.arpa").len(),
            2,
            "each glue record once"
        );
        assert_eq!(broken(&full), None);
        let cuts = "kids IN NS ns.kids\n\
                    kids IN DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118\n\
                    ns.kids IN A 192.168.2.2\nns.kids IN AAAA 2001:db8::2\nlab IN NS ns.kids\n";
        let plain = zone(&BODY.replace(cuts, ""));
        assert_eq!(order(&plain).len() + 5, sent.len());
    }

    /// The forms of a transfer are the transferable part of the digest of the zone. After one
    /// changed address, they are not the part of the zone before.
    #[test]
    fn the_records_of_a_transfer_are_the_transferable_part_of_the_digest() {
        let full = zone(BODY);
        let forms = |zone: &Zone| -> Vec<Vec<u8>> {
            let sent = order(zone);
            let mut forms: Vec<Vec<u8>> = sent[..sent.len() - 1]
                .iter()
                .map(|record| {
                    let mut form = Vec::new();
                    record.write(&mut form).unwrap();
                    form
                })
                .collect();
            forms.sort_unstable();
            forms
        };
        assert_eq!(forms(&full), full.transferable());
        let changed = zone(&BODY.replace("192.0.2.25", "192.0.2.26"));
        assert_ne!(forms(&changed), full.transferable());
        assert_eq!(forms(&changed), changed.transferable());
    }

    /// A record turned off, an ANAME and a time are no part of a transfer, though the zone holds
    /// each of them.
    #[test]
    fn a_transfer_holds_no_record_turned_off_no_aname_and_no_time() {
        let full = zone(BODY);
        let sent = order(&full);
        assert_eq!(
            full.turned_off().len(),
            1,
            "the zone holds the record turned off"
        );
        assert!(named(&sent, "gone.home.arpa").is_empty());
        assert_eq!(full.anames().len(), 1, "the zone holds the ANAME");
        assert!(named(&sent, "edge.home.arpa").is_empty());
        let timed = named(&sent, "t.home.arpa");
        assert!(full.time_of(timed[0]).is_some(), "the zone holds the time");
        assert_eq!((timed.len(), timed[0].ttl.seconds()), (1, 300));
    }

    /// A stopped zone holds no record, and gives none: no stream without its SOA at both ends.
    #[test]
    fn a_stopped_zone_gives_no_transfer() {
        let live = zone(BODY);
        assert_eq!(order(&live).len(), live.holds().count() + 1);
        let stopped = live.with_stopped(Arc::from("a test"));
        assert_eq!(order(&stopped).len(), 0);
        assert_eq!(broken(&stopped), None);
    }

    /// After an update, both ends carry the serial that the update moved to.
    #[test]
    fn a_transfer_after_an_update_carries_the_new_serial_at_both_ends() {
        let (updated, replayed) = updated_and_replayed(&zone(BODY));
        for after in [updated, replayed] {
            let sent = order(&after);
            let serial = |record: &Record<'_>| match &record.rdata {
                RData::Soa(soa) => soa.serial.value(),
                _ => 0,
            };
            assert_eq!((serial(sent[0]), serial(sent[sent.len() - 1])), (2, 2));
            assert_eq!(named(&sent, "added.home.arpa").len(), 1);
            assert_eq!(broken(&after), None);
        }
    }

    /// The rules hold on 500 drawn zones, each with drawn lines, records turned off, and up to three
    /// cuts with glue and a DS. Nearly every drawn zone reads, and most hold a cut.
    #[test]
    fn transfer_order_holds_its_rules_on_drawn_zones() {
        let (mut cuts_seen, mut read) = (0, 0);
        for seed in 1..=500u64 {
            let mut draw = Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut body = String::new();
            for _ in 0..draw.below(60) {
                body.push_str(&draw.line());
                body.push('\n');
            }
            for cut in 0..draw.below(4) {
                body.push_str(&format!(
                    "c{cut} IN NS ns.c{cut}\nns.c{cut} IN A 10.0.0.{cut}\n"
                ));
                if draw.below(2) == 0 {
                    body.push_str(&format!(
                        "c{cut} IN DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A29211{cut}\n"
                    ));
                }
                cuts_seen += 1;
            }
            if draw.below(3) == 0 {
                body.push_str("edge IN ANAME lb.example.net.\n");
            }
            let Ok(drawn) = Zone::read(
                ZoneId::new("home-arpa").unwrap(),
                Name::from_text("home.arpa").unwrap(),
                &format!("{HEAD}{body}"),
            ) else {
                continue;
            };
            assert_eq!(broken(&drawn), None, "seed {seed}:\n{body}");
            read += 1;
        }
        assert!(
            read > 450 && cuts_seen > 300,
            "{read} zones read, {cuts_seen} cuts drawn"
        );
    }

    /// The shared rules refuse a stream with the SOA in its middle, one with a record left out,
    /// and one with a record twice, so a rule that passes everything cannot stand in for them.
    #[test]
    fn the_shared_rules_refuse_a_broken_order() {
        let full = zone(BODY);
        let holds: Vec<&Record<'static>> = full.holds().collect();
        let forms = full.transferable();
        let good = order(&full);
        assert_eq!(transfer_rules::broken(&good, &holds, &forms), None);
        let mut middle = good.clone();
        middle.insert(2, good[0]);
        let mut short = good.clone();
        short.remove(1);
        let mut twice = good.clone();
        twice.insert(1, good[1]);
        let none: Vec<&Record<'static>> = Vec::new();
        for (what, bad) in [
            ("middle", middle),
            ("short", short),
            ("twice", twice),
            ("empty", none),
        ] {
            assert!(
                transfer_rules::broken(&bad, &holds, &forms).is_some(),
                "{what}"
            );
        }
    }
}

mod lookups {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    /// `home.arpa` with cuts at `kids` and `lab` and records below `deep`, which it does not cut,
    /// and the zones below it: `kids` at a cut, `x.lab` below a cut, `deep` with no cut, and
    /// `g.kids` below `kids`. `xhome.arpa` shares the last octets of the apex and is no zone below
    /// it, and `example.com` is beside it.
    fn family() -> Vec<Zone> {
        let parent = zone(
            "kids IN NS ns.kids\nns.kids IN A 192.168.2.2\nlab IN NS ns.lab\n\
             ns.lab IN A 192.168.3.3\na.deep IN A 192.0.2.40\n",
        );
        vec![
            parent,
            zone_at(
                "kids",
                "kids.home.arpa",
                "g IN NS ns.g\nns.g IN A 192.168.4.4\n",
            ),
            zone_at("x-lab", "x.lab.home.arpa", ""),
            zone_at("deep", "deep.home.arpa", ""),
            zone_at("g-kids", "g.kids.home.arpa", ""),
            zone_at("xhome", "xhome.arpa", ""),
            zone_at("example", "example.com", ""),
        ]
    }

    fn apexes<'z>(zones: impl Iterator<Item = &'z Zone>) -> Vec<String> {
        zones.map(|zone| zone.apex().to_string()).collect()
    }

    /// `at_apex` gives the operator's zone at its apex in any case, and the `Arc` that the set
    /// shares: a set built from this one for another zone gives the same `Arc` for this one. Names
    /// below an apex, a zone turned off and a zone this build serves give none.
    #[test]
    fn at_apex_finds_an_operators_zone_at_its_apex_in_any_case() {
        let mut zones = family();
        zones.push(zone_at("off", "off.home.arpa", "").with_enabled(false));
        let set = Zones::new(zones, Served::Locally).unwrap();
        let home = set.at_apex(&name("HOME.Arpa")).unwrap();
        assert_eq!(home.id().as_str(), "home-arpa");
        let next = set
            .with_zone(zone_at("kids", "kids.home.arpa", ""))
            .unwrap();
        assert!(
            Arc::ptr_eq(home, next.at_apex(&name("home.arpa")).unwrap()),
            "shared"
        );
        let kids = |set: &Zones| Arc::clone(set.at_apex(&name("kids.home.arpa")).unwrap());
        assert!(
            !Arc::ptr_eq(&kids(&set), &kids(&next)),
            "the zone that changed"
        );
        for none in [
            "www.home.arpa",
            "off.home.arpa",
            "10.in-addr.arpa",
            "nowhere.example",
        ] {
            assert!(set.at_apex(&name(none)).is_none(), "{none}");
        }
        assert!(
            set.covering(&name("10.in-addr.arpa")).is_some(),
            "the built-in zone is there"
        );
    }

    /// A stopped zone answers, with SERVFAIL, so `at_apex` gives it and the pipeline can say so.
    #[test]
    fn at_apex_gives_a_stopped_zone() {
        let set = Zones::new(family(), Served::Upstream).unwrap();
        let stopped = set.with_stopped(&[(ZoneId::new("deep").unwrap(), Arc::from("a test"))]);
        let deep = stopped.at_apex(&name("deep.home.arpa")).unwrap();
        assert_eq!(deep.stopped(), Some("a test"));
        assert_eq!(
            set.at_apex(&name("deep.home.arpa")).unwrap().stopped(),
            None
        );
    }

    /// `at_apex` agrees with a walk of the set for every apex and a name below each, in three
    /// spellings of case.
    #[test]
    fn at_apex_agrees_with_a_walk_of_the_set() {
        let set = Zones::new(family(), Served::Locally).unwrap();
        let mut asked = 0;
        for zone in set.iter() {
            for text in [zone.apex().to_string(), format!("below.{}", zone.apex())] {
                for spelling in [text.clone(), text.to_uppercase(), text.to_lowercase()] {
                    let asking = name(&spelling);
                    let model = set
                        .iter()
                        .find(|held| {
                            held.origin() == Origin::Operator
                                && held.enabled()
                                && held.apex() == &asking
                        })
                        .map(|held| held.id().clone());
                    let found = set.at_apex(&asking).map(|held| held.id().clone());
                    assert_eq!(found, model, "{spelling}");
                    asked += usize::from(model.is_some());
                }
            }
        }
        assert_eq!(
            asked, 21,
            "seven zones of an operator, three spellings each"
        );
    }

    /// Every hosted zone below the parent is a descendant: at a cut, below a cut, with no cut, and
    /// below another descendant. A zone beside it, one whose apex only ends in the same octets, and
    /// the parent itself are not.
    #[test]
    fn every_hosted_zone_below_a_zone_is_a_descendant_at_a_cut_or_not() {
        let set = Zones::new(family(), Served::Upstream).unwrap();
        let of = |apex: &str| apexes(set.descendants(set.at_apex(&name(apex)).unwrap()));
        let below = [
            "kids.home.arpa.",
            "x.lab.home.arpa.",
            "deep.home.arpa.",
            "g.kids.home.arpa.",
        ];
        assert_eq!(of("home.arpa"), below);
        assert_eq!(of("kids.home.arpa"), ["g.kids.home.arpa."]);
        assert!(of("deep.home.arpa").is_empty());
        assert!(of("xhome.arpa").is_empty());
    }

    /// A zone turned off is no descendant, and a stopped one is: its `query_from` still guards its
    /// names.
    #[test]
    fn a_zone_turned_off_is_no_descendant_and_a_stopped_one_is() {
        let mut zones = family();
        zones[3] = zones[3].clone().with_enabled(false);
        let set = Zones::new(zones, Served::Upstream).unwrap();
        let parent = set.at_apex(&name("home.arpa")).unwrap();
        assert!(!apexes(set.descendants(parent)).contains(&"deep.home.arpa.".to_string()));
        let set = Zones::new(family(), Served::Upstream).unwrap();
        let stopped = set.with_stopped(&[(ZoneId::new("deep").unwrap(), Arc::from("a test"))]);
        let parent = stopped.at_apex(&name("home.arpa")).unwrap();
        assert!(apexes(stopped.descendants(parent)).contains(&"deep.home.arpa.".to_string()));
    }

    /// A zone that this build serves below an operator's zone is no descendant. An operator's zone
    /// at the same apex is one.
    #[test]
    fn a_zone_this_build_serves_is_no_descendant() {
        let parent = || zone_at("192", "192.in-addr.arpa", "168 IN NS ns.example.com.\n");
        let set = Zones::new(vec![parent()], Served::Locally).unwrap();
        assert!(
            set.covering(&name("1.168.192.in-addr.arpa")).is_some(),
            "the built-in zone"
        );
        let of =
            |set: &Zones| apexes(set.descendants(set.at_apex(&name("192.in-addr.arpa")).unwrap()));
        assert!(of(&set).is_empty());
        let mine = zone_at("168", "168.192.in-addr.arpa", "");
        let set = Zones::new(vec![parent(), mine], Served::Locally).unwrap();
        assert_eq!(of(&set), ["168.192.in-addr.arpa."]);
    }

    /// The descendants come in the order of the set, so a warning that names one names the same one
    /// on every run.
    #[test]
    fn the_descendants_come_in_the_order_of_the_set() {
        let mut zones = family();
        zones.swap(1, 3);
        let set = Zones::new(zones, Served::Upstream).unwrap();
        let parent = set.at_apex(&name("home.arpa")).unwrap();
        assert_eq!(
            apexes(set.descendants(parent)),
            [
                "deep.home.arpa.",
                "x.lab.home.arpa.",
                "kids.home.arpa.",
                "g.kids.home.arpa."
            ]
        );
    }
}
