//! The entries of an answer for the zones that take the default of `query_from`.

use std::sync::Arc;
use tadoru_core::Revision;

use super::*;

fn server(text: &str) -> crate::Server {
    let raw: crate::raw::Server = toml::from_str(text).unwrap();
    crate::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
}

fn node(text: &str) -> crate::Node {
    let raw: crate::raw::Node = toml::from_str(text).unwrap();
    crate::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

/// A zone of the operator `id`, at `<id>.example`, with the list `own` of `query_from` in its
/// `zone.toml`, or none.
fn zone(id: &str, own: Option<&str>) -> zone::Zone {
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let zone = zone::Zone::read(
        zone::ZoneId::new(id).unwrap(),
        dns_proto::Name::from_text(&format!("{id}.example")).unwrap(),
        text,
    )
    .unwrap();
    match own {
        Some(net) => zone.with_overrides(zone::Overrides::new(
            None,
            None,
            Some(vec![dns_proto::IpNet::parse(net).unwrap()]),
        )),
        None => zone,
    }
}

/// A snapshot of `revision` with `server`, `node` and the zones `zones`.
fn snapshot(
    revision: u64,
    server: crate::Server,
    node: crate::Node,
    zones: Vec<zone::Zone>,
) -> crate::Snapshot {
    crate::Snapshot::new(
        Revision::new(revision),
        node,
        server,
        crate::Blocking::default(),
        Default::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zone::Zones::new(zones, zone::Served::Locally).unwrap()),
    )
}

/// The codes of `list`.
fn codes(list: &[RevisionWarning]) -> Vec<WarningCode> {
    list.iter().map(|warning| warning.code).collect()
}

/// The network outside the default of `query_from` that the tests put in `allow_recursion`.
const ROUTED: &str = "allow_recursion = [\"192.168.1.0/24\", \"203.0.113.0/24\"]\n";

/// A revision that adds a zone with no list, while `[zones]` writes none, gives
/// `zone_reach_default` once, about `server.toml`, in the words of the info line. So does a
/// revision with no revision before it. A revision that keeps the zones gives none. Breaks: count
/// the zones before from the revision after, or give the entry wherever a zone takes the default.
#[test]
fn a_new_zone_on_the_default_gives_the_entry_once() {
    let before = snapshot(
        1,
        server(""),
        node(""),
        vec![zone("own", Some("0.0.0.0/0"))],
    );
    let after = snapshot(
        2,
        server(""),
        node(""),
        vec![zone("own", Some("0.0.0.0/0")), zone("home", None)],
    );
    let entries = reach_warnings(Some(&before), &after);
    assert_eq!(
        entries,
        [RevisionWarning {
            file: PathBuf::from("server.toml"),
            code: WarningCode::ZoneReachDefault,
            detail: String::from(DEFAULT_WORDS),
        }]
    );
    assert_eq!(
        codes(&reach_warnings(None, &after)),
        [WarningCode::ZoneReachDefault]
    );
    let kept = snapshot(
        3,
        server(""),
        node(""),
        vec![zone("own", Some("0.0.0.0/0")), zone("home", None)],
    );
    assert!(reach_warnings(Some(&after), &kept).is_empty());
}

/// A network of `allow_recursion` outside the default gives `zone_reach_uncovered` about
/// `node.toml`, in the words of the warning of the log, where one zone takes the default, and
/// none where every zone has a list of its own. Break: drop the condition that a zone takes it.
#[test]
fn an_uncovered_network_gives_its_entry_while_a_zone_takes_the_default() {
    let routed = node(ROUTED);
    let on = snapshot(1, server(""), routed.clone(), vec![zone("home", None)]);
    let entries = reach_warnings(Some(&on), &on);
    let net = dns_proto::IpNet::parse("203.0.113.0/24").unwrap();
    assert_eq!(
        entries,
        [RevisionWarning {
            file: PathBuf::from("node.toml"),
            code: WarningCode::ZoneReachUncovered,
            detail: uncovered_words("allow_recursion", &net),
        }]
    );
    let own = snapshot(1, server(""), routed, vec![zone("home", Some("0.0.0.0/0"))]);
    assert!(reach_warnings(None, &own).is_empty());
}

/// A `[zones]` that writes the default list counts no zone here, because the file writes the
/// setting: from a `[zones]` that writes the world, a revision that writes the default list gives
/// no `zone_reach_default`, and no `zone_reach_uncovered` for the network of the node. The
/// revision that then takes the written list out gives `zone_reach_default`, where the log of the
/// binary, which counts by the list in force, writes no info line. Break: count by the list in
/// force (`query_from()` equal to the default) in place of the written flag.
#[test]
fn a_written_default_list_counts_no_zone() {
    let world = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let written = "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \
                   \"172.16.0.0/12\", \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \
                   \"fc00::/7\"]\n";
    let at = |revision: u64, text: &str| {
        snapshot(
            revision,
            server(text),
            node(ROUTED),
            vec![zone("home", None)],
        )
    };
    assert_eq!(
        at(2, written).server.zone_defaults().query_from(),
        crate::zone_defaults::ZoneDefaults::default().query_from(),
        "the premise: the written list is the default"
    );
    assert!(reach_warnings(Some(&at(1, world)), &at(2, written)).is_empty());
    assert_eq!(
        codes(&reach_warnings(Some(&at(2, written)), &at(3, ""))),
        [
            WarningCode::ZoneReachDefault,
            WarningCode::ZoneReachUncovered
        ]
    );
}

/// The info line shows at a start and at a rise, and not where the count stays or falls, or where
/// no zone takes the default. Break: show it at every revision.
#[test]
fn the_line_shows_at_a_start_and_at_a_rise() {
    assert_eq!(default_line(None, 1), Some(DEFAULT_WORDS));
    assert_eq!(default_line(Some(1), 2), Some(DEFAULT_WORDS));
    assert_eq!(default_line(Some(2), 2), None);
    assert_eq!(default_line(Some(3), 2), None);
    assert_eq!(default_line(None, 0), None);
}
