//! The encrypted endpoints this node names at `_dns.resolver.arpa`, built from `node.toml` once
//! per revision (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
//!
//! `pipeline` builds the records from what each plain address has. This module reads which
//! encrypted listener sits on which plain address, because the listener lists belong to the
//! binary's reading of `node.toml`.

use std::net::IpAddr;

use pipeline::designation::{self, Designation, Listening};
use tadoru_core::DiscoveryReport;

/// The designation of the node of `snapshot`, or `None` where it names no host, turned advertising
/// off, has no encrypted DNS listener, or has no local answer of one address with a set.
pub(crate) fn of(snapshot: &config::Snapshot) -> Option<Designation> {
    built(snapshot).0
}

/// The designation of the node of `snapshot`, and the discovery part of the health report.
///
/// The set of one plain address alone: the one address that the local zones of the node answer
/// for `tls_server_name`. A client that follows the records can look the name up again and use any
/// address of the answer, so the server builds the designation from its own answer, and the
/// client lands on the address it asked. No local record, two addresses, one A and one AAAA
/// record, an address with no set, and a stopped zone each give no designation. The report names
/// each of them, each set the local answer leaves out, and a path that gives no DoH record.
pub(crate) fn built(snapshot: &config::Snapshot) -> (Option<Designation>, DiscoveryReport) {
    built_of(&snapshot.node, &snapshot.zones)
}

/// [`built`] from the node and the zones alone, for the zones that an update publishes, where
/// the rest of the revision stays.
pub(crate) fn built_of(
    node: &config::Node,
    zones: &zone::Zones,
) -> (Option<Designation>, DiscoveryReport) {
    // A name with no encrypted DNS listener is there for the doors of the console and of the API
    // and for the help page of DoH (`11-console-parity/07-web-service.md`, decision 324). It has
    // nothing to advertise, so its report holds no problem either.
    let Some(target) = node
        .tls_server_name()
        .filter(|_| node.advertise_encrypted() && encrypted_dns(node))
    else {
        return (None, DiscoveryReport::default());
    };
    let name = target.to_string().trim_end_matches('.').to_owned();
    let listening = listening(node);
    let all = Designation::new(target, &listening, node.http_path());
    let local_answer = designation::local_answer(zones, target);
    let mut problems = Vec::new();
    let path = node.http_path();
    let serves_http = listening
        .iter()
        .any(|each| !each.https.is_empty() || !each.http3.is_empty());
    if serves_http && designation::doh_template(path).is_none() {
        problems.push(format!(
            "http_path {path:?} gives no DoH record. A client could expand or normalize a path of \
             other characters to another path. Use letters, digits, \"-\", \".\", \"_\" and \"~\" \
             between the slashes, {} octets at most",
            designation::LONGEST_PATH
        ));
    }
    let stopped = zones.covering(target).and_then(|zone| {
        zone.stopped()
            .map(|reason| (zone.id().to_string(), reason.to_owned()))
    });
    let kept = match local_answer[..] {
        // The zone that covers the name answers SERVFAIL, so a record in its files does not help.
        [] if let Some((zone, reason)) = stopped => {
            problems.push(format!(
                "the zone {zone} covers {name}, and the start stopped it, so it answers SERVFAIL: \
                 {reason}"
            ));
            None
        }
        [] => {
            problems.push(format!(
                "the local zones answer {name} with no address, and the answer names the set of \
                 that one address. Write an A or AAAA record of {name} in a zone of this node"
            ));
            None
        }
        [address] => match all.keeping(address) {
            Some(kept) => Some(kept),
            None => {
                problems.push(format!(
                    "the local zones answer {name} with {address}, and no encrypted listener is \
                     on {address} beside a plain one"
                ));
                None
            }
        },
        _ => {
            let list: Vec<String> = local_answer.iter().map(ToString::to_string).collect();
            problems.push(format!(
                "the local zones answer {name} with {}, and the answer names the set of one \
                 address. Keep one A or AAAA record of {name}",
                list.join(", ")
            ));
            None
        }
    };
    let named: Vec<IpAddr> = kept
        .as_ref()
        .map(|kept| kept.sets().iter().map(|set| set.address()).collect())
        .unwrap_or_default();
    for set in all.sets() {
        if named.contains(&set.address()) {
            continue;
        }
        let mut words: Vec<&str> = set
            .records()
            .iter()
            .map(|(endpoint, _)| endpoint.word())
            .collect();
        words.dedup();
        problems.push(format!(
            "the {} records of {} are not named, because the answer names the address that the \
             local zones give {name}",
            words.join(" and "),
            set.address()
        ));
    }
    let report = DiscoveryReport {
        name: Some(name),
        local_answer,
        sets: named,
        problems,
        plain: listening.iter().map(|each| each.address).collect(),
        candidates: all.sets().iter().map(|set| set.address()).collect(),
        opportunistic: kept
            .iter()
            .flat_map(Designation::sets)
            .filter(|set| {
                set.records().iter().any(|(endpoint, _)| {
                    matches!(
                        endpoint,
                        designation::Endpoint::Dot | designation::Endpoint::Doq
                    )
                })
            })
            .map(designation::Set::address)
            .collect(),
        // The listener set fills this from the certificate that serves.
        certificate: None,
    };
    (kept, report)
}

/// Whether `node` has a DNS listener that discovery can name: an address in `tls_listen`,
/// `https_listen`, `quic_listen` or `http3_listen`. The plain HTTP of a reverse proxy and the
/// doors of the console and of the API are not.
fn encrypted_dns(node: &config::Node) -> bool {
    [
        node.tls_listen(),
        node.https_listen(),
        node.quic_listen(),
        node.http3_listen(),
    ]
    .iter()
    .any(|list| !list.is_empty())
}

/// What each plain address has: the ports of every encrypted listener on that same address.
///
/// A listener with an IPv6 scope, such as `fe80::1%7`, has no set. A record and a local AAAA
/// record carry no scope, so a client could not tell the link of the listener from them, and
/// `fe80::1%7` and `fe80::1%8` are two listeners on two links.
fn listening(node: &config::Node) -> Vec<Listening> {
    let mut plain: Vec<IpAddr> = node
        .listen()
        .iter()
        .map(tadoru_core::ListenEntry::address)
        .filter(unscoped)
        .map(|address| address.ip())
        .collect();
    plain.sort_unstable();
    plain.dedup();
    plain
        .into_iter()
        .map(|address| Listening {
            address,
            dot: ports(node.tls_listen(), address),
            https: ports(node.https_listen(), address),
            doq: ports(node.quic_listen(), address),
            http3: ports(node.http3_listen(), address),
        })
        .collect()
}

/// The ports of the listeners in `list` on `address`, scoped ones left out.
fn ports(list: &[tadoru_core::ListenEntry], address: IpAddr) -> Vec<u16> {
    list.iter()
        .map(tadoru_core::ListenEntry::address)
        .filter(|listener| unscoped(listener) && listener.ip() == address)
        .map(|listener| listener.port())
        .collect()
}

/// Whether `address` names no IPv6 scope.
fn unscoped(address: &std::net::SocketAddr) -> bool {
    match address {
        std::net::SocketAddr::V4(_) => true,
        std::net::SocketAddr::V6(six) => six.scope_id() == 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;

    /// The plain and encrypted listeners of the tests: plain on A and B, DoT on both.
    pub(crate) const BOTH: &str = "listen = [\"192.168.1.2:53\", \"192.168.1.3:53\"]\n\
                        tls_listen = [\"192.168.1.2:853\", \"192.168.1.3:853\"]\n\
                        tls_server_name = \"dns.home.arpa\"";

    /// A revision of the node `text`, with the two certificate files every encrypted listener
    /// needs, and a zone of `home.arpa` that holds `lines`.
    pub(crate) fn snapshot(text: &str, lines: &str) -> config::Snapshot {
        let text = format!(
            "{text}\ntls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
             tls_private_key_file = \"/etc/tadoru/key.pem\"\n"
        );
        let raw: config::raw::Node = toml::from_str(&text).unwrap();
        let node = config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let zone = zone::Zone::read(
            zone::ZoneId::new("home").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            &format!("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n{lines}"),
        )
        .unwrap();
        config::Snapshot::new(
            1,
            node,
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap()),
        )
    }

    /// The plain addresses of the sets of a designation.
    fn addresses(designation: &Designation) -> Vec<IpAddr> {
        designation.sets().iter().map(|set| set.address()).collect()
    }

    /// Two plain addresses and a DoT listener on one of them give one set, for that address.
    #[test]
    fn a_dot_listener_gives_the_set_of_its_own_address() {
        let designation = of(&snapshot(
            "listen = [\"192.168.1.2:53\", \"192.168.1.3:53\"]\n\
             tls_listen = [\"192.168.1.2:853\"]\n\
             tls_server_name = \"dns.home.arpa\"",
            "dns IN A 192.168.1.2\n",
        ))
        .expect("a designation");
        assert_eq!(
            addresses(&designation),
            ["192.168.1.2".parse::<IpAddr>().unwrap()]
        );
    }

    /// No host name, or advertising off, gives no designation.
    #[test]
    fn no_name_or_advertising_off_gives_none() {
        let listeners = "listen = [\"192.168.1.2:53\"]\ntls_listen = [\"192.168.1.2:853\"]";
        assert!(of(&snapshot(listeners, "dns IN A 192.168.1.2\n")).is_none());
        assert!(
            of(&snapshot(
                &format!(
                    "{listeners}\ntls_server_name = \"dns.home.arpa\"\nadvertise_encrypted = false"
                ),
                "dns IN A 192.168.1.2\n",
            ))
            .is_none()
        );
    }

    /// With a local answer of A, the designation holds the set of A alone, so a query on the plain
    /// address B finds no set and gets NODATA.
    #[test]
    fn the_local_answer_keeps_the_set_of_its_address() {
        let designation = of(&snapshot(BOTH, "dns IN A 192.168.1.2\n")).expect("a designation");
        assert_eq!(
            addresses(&designation),
            ["192.168.1.2".parse::<IpAddr>().unwrap()]
        );
        assert!(
            designation
                .for_address("192.168.1.3".parse().unwrap())
                .is_none()
        );
    }

    /// A local answer that is not exactly one address with a set gives no designation: no
    /// record, two A records, one A and one AAAA record, and one address with no set.
    #[test]
    fn a_local_answer_of_anything_but_one_address_gives_none() {
        for lines in [
            "",
            "dns IN A 192.168.1.2\ndns IN A 192.168.1.3\n",
            "dns IN A 192.168.1.2\ndns IN AAAA 2001:db8::2\n",
            "dns IN A 192.168.1.9\n",
            "dns IN CNAME nas\nnas IN A 192.168.1.2\n",
        ] {
            assert!(of(&snapshot(BOTH, lines)).is_none(), "{lines:?}");
        }
    }

    /// A scoped listener has no set, plain or encrypted, because no record carries its link.
    #[test]
    fn a_scoped_listener_gives_no_set() {
        for text in [
            "listen = [\"[fe80::1%7]:53\"]\ntls_listen = [\"[fe80::1%8]:853\"]",
            "listen = [\"[fe80::1%7]:53\"]\ntls_listen = [\"[fe80::1%7]:853\"]",
        ] {
            let designation = of(&snapshot(
                &format!("{text}\ntls_server_name = \"dns.home.arpa\""),
                "dns IN AAAA fe80::1\n",
            ));
            assert!(designation.is_none(), "{text}");
        }
    }

    /// No listener list takes a wildcard address, so no set can stand on `0.0.0.0`.
    #[test]
    fn a_wildcard_listener_is_refused_before_it_could_make_a_set() {
        for text in [
            "listen = [\"0.0.0.0:53\"]",
            "tls_listen = [\"0.0.0.0:853\"]",
            "https_listen = [\"[::]:443\"]",
        ] {
            let raw: config::raw::Node = toml::from_str(&format!(
                "{text}\ntls_certificate_file = \"/etc/tadoru/cert.pem\"\n\
                 tls_private_key_file = \"/etc/tadoru/key.pem\"\n"
            ))
            .unwrap();
            assert!(
                config::Node::validate(raw, std::path::Path::new("node.toml")).is_err(),
                "{text}"
            );
        }
    }

    /// The report names the local answer and the set, and nothing is wrong where every set is
    /// named.
    #[test]
    fn the_report_of_a_node_with_one_set() {
        let (designation, report) = built(&snapshot(
            "listen = [\"192.168.1.2:53\"]\ntls_listen = [\"192.168.1.2:853\"]\n\
             tls_server_name = \"dns.home.arpa\"",
            "dns IN A 192.168.1.2\n",
        ));
        assert!(designation.is_some());
        let address: IpAddr = "192.168.1.2".parse().unwrap();
        assert_eq!(
            report,
            DiscoveryReport {
                name: Some(String::from("dns.home.arpa")),
                local_answer: vec![address],
                sets: vec![address],
                problems: Vec::new(),
                plain: vec![address],
                candidates: vec![address],
                opportunistic: vec![address],
                certificate: None,
            }
        );
    }

    /// The report names each set that the local answer leaves out, with its transports, and a
    /// local answer that is not one address with a set.
    #[test]
    fn the_report_names_what_the_local_answer_leaves_out() {
        let (_, report) = built(&snapshot(BOTH, "dns IN A 192.168.1.2\n"));
        assert_eq!(report.sets, ["192.168.1.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
        assert!(
            report.problems[0].contains("DoT records of 192.168.1.3"),
            "{:?}",
            report.problems
        );

        for (lines, says) in [
            ("", "with no address"),
            (
                "dns IN A 192.168.1.2\ndns IN A 192.168.1.3\n",
                "192.168.1.2, 192.168.1.3",
            ),
            (
                "dns IN A 192.168.1.9\n",
                "no encrypted listener is on 192.168.1.9",
            ),
        ] {
            let (designation, report) = built(&snapshot(BOTH, lines));
            assert!(designation.is_none());
            assert!(report.sets.is_empty());
            assert!(
                report.problems[0].contains(says),
                "{lines:?}: {:?}",
                report.problems
            );
            assert_eq!(
                report.problems.len(),
                3,
                "both sets are named as left out: {lines:?}"
            );
        }
    }

    /// Where the zone that covers the name is stopped, the report names the stop and its reason
    /// rather than asking for a record, which the files of the zone hold.
    #[test]
    fn the_report_names_a_stopped_zone() {
        let mut stopped = snapshot(BOTH, "dns IN A 192.168.1.2\n");
        let home = zone::ZoneId::new("home").unwrap();
        stopped.zones = std::sync::Arc::new(
            stopped
                .zones
                .with_stopped(&[(home, std::sync::Arc::from("the journal is damaged"))]),
        );
        let (designation, report) = built(&stopped);
        assert!(designation.is_none());
        assert!(
            report.problems[0]
                .contains("the zone home covers dns.home.arpa, and the start stopped it"),
            "{:?}",
            report.problems
        );
        assert!(report.problems[0].contains("the journal is damaged"));
        assert!(
            !report
                .problems
                .iter()
                .any(|problem| problem.contains("Write an A"))
        );
    }

    /// A path that gives no DoH record is named, and the DoT record stays.
    #[test]
    fn the_report_names_a_path_with_no_doh_record() {
        let (designation, report) = built(&snapshot(
            "listen = [\"192.168.1.2:53\"]\ntls_listen = [\"192.168.1.2:853\"]\n\
             https_listen = [\"192.168.1.2:443\"]\nhttp_path = \"/%64ns-query\"\n\
             tls_server_name = \"dns.home.arpa\"",
            "dns IN A 192.168.1.2\n",
        ));
        assert!(designation.is_some());
        assert_eq!(report.problems.len(), 1);
        assert!(
            report.problems[0].contains("/%64ns-query"),
            "{:?}",
            report.problems
        );
    }

    /// No name, or advertising off, gives an empty report, which the health route leaves out.
    #[test]
    fn no_name_gives_an_empty_report() {
        let (_, report) = built(&snapshot("listen = [\"192.168.1.2:53\"]", ""));
        assert_eq!(report, DiscoveryReport::default());
    }

    /// Each of the four encrypted DNS lists alone is enough for a designation, on the address of
    /// the plain listener that the local zones give the name. Break: one arm of `encrypted_dns`
    /// dropped, which gives no designation and the default report for that list.
    #[test]
    fn each_encrypted_dns_list_alone_gives_a_designation() {
        for list in ["tls_listen", "https_listen", "quic_listen", "http3_listen"] {
            let (designation, report) = built(&snapshot(
                &format!(
                    "listen = [\"192.168.1.2:53\"]\n{list} = [\"192.168.1.2:8853\"]\n\
                     tls_server_name = \"dns.home.arpa\""
                ),
                "dns IN A 192.168.1.2\n",
            ));
            assert!(designation.is_some(), "{list}: {:?}", report.problems);
            assert_eq!(report.name.as_deref(), Some("dns.home.arpa"), "{list}");
        }
    }

    /// A console-only node with a name loads, advertises nothing and reports no problem of
    /// discovery, with no local record of the name and with one: its health has no discovery
    /// object. The plain HTTP of a reverse proxy beside the console is no DNS listener of
    /// discovery either. Break: the check of the four encrypted DNS lists left out, which reports
    /// "with no address" with no record, and "no encrypted listener is on" with one.
    #[test]
    fn a_console_only_node_reports_no_discovery() {
        for doors in [
            "console_listen = [\"192.168.1.2:8443\"]",
            "api_listen = [\"192.168.1.2:9443\"]",
            "console_listen = [\"192.168.1.2:8443\"]\nhttp_listen = [\"127.0.0.1:8080\"]",
        ] {
            for lines in ["", "dns IN A 192.168.1.2\n"] {
                let (designation, report) = built(&snapshot(
                    &format!(
                        "listen = [\"192.168.1.2:53\"]\n{doors}\n\
                         tls_server_name = \"dns.home.arpa\""
                    ),
                    lines,
                ));
                assert!(designation.is_none(), "{doors}, {lines:?}");
                assert_eq!(report, DiscoveryReport::default(), "{doors}, {lines:?}");
            }
        }
    }
}
