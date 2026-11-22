//! The line of the log while zones of the operator take the default of `query_from`, which holds
//! the private and local ranges alone. A server that answered the internet from its zones before
//! this build stops doing so at the upgrade, and this line is where an operator who never wrote the
//! setting reads why.

/// How many zones of the operator in `zones` take the default of `query_from`: on, and with no
/// list of their own in `zone.toml`. Zero where `[zones]` of `server.toml` writes the setting,
/// because no zone then takes the default.
pub(crate) fn taking_default(server: &config::Server, zones: &zone::Zones) -> usize {
    if server.zone_defaults().query_from_written() {
        return 0;
    }
    without_a_list(zones)
}

/// [`taking_default`] for the settings that ran before a revision, which carry the list of
/// `[zones]` in force but not whether the file wrote it. The list in force counts: a revision
/// that keeps what those zones answer says nothing.
pub(crate) fn took_default(settings: &pipeline::Settings) -> usize {
    if settings.zone_query_from != config::zone_defaults::ZoneDefaults::default().query_from() {
        return 0;
    }
    without_a_list(&settings.zones)
}

/// The zones of the operator that are on and name no `query_from` of their own.
fn without_a_list(zones: &zone::Zones) -> usize {
    zones
        .iter()
        .filter(|zone| {
            zone.origin() == zone::Origin::Operator
                && zone.enabled()
                && zone.overrides().query_from().is_none()
        })
        .count()
}

/// The lines, where `now` zones take the default. The info line at a start (`before` is `None`),
/// and at a revision where more zones take it than before; a revision that keeps the count says
/// nothing, so a change of another file adds no line. And at each start and each revision, a
/// warning for each network of `allow_recursion`, and of `encrypted_allow_recursion` where an
/// encrypted listener reads it, that the default does not hold whole: the server resolves for those
/// clients, and these zones refuse them, which is the surprise of an operator who widened the
/// recursion list and never wrote `query_from`.
pub(crate) fn note(before: Option<usize>, now: usize, node: &config::Node, revision: u64) {
    if let Some(line) = line(before, now) {
        tracing::info!(revision, zones = now, "{line}");
    }
    if now == 0 {
        return;
    }
    for (setting, net) in uncovered(node) {
        tracing::warn!(
            revision,
            zones = now,
            %net,
            setting,
            "{setting} names {net}, which the default of query_from leaves out, so these zones \
             refuse those clients. Write the networks that may ask the zones in query_from of \
             [zones] in server.toml"
        );
    }
}

/// The allow entries of `allow_recursion` that the default of `query_from` does not hold whole, and
/// those of `encrypted_allow_recursion` where a listener of the node reads that list, each with the
/// name of its setting, in the order of the file. A node with no encrypted listener never answers
/// by the encrypted list, so a warning about it would point at nothing.
fn uncovered(node: &config::Node) -> Vec<(&'static str, dns_proto::IpNet)> {
    let defaults = config::zone_defaults::ZoneDefaults::default();
    let covered = |net: &dns_proto::IpNet| {
        defaults
            .query_from()
            .iter()
            .any(|wide| wide.prefix() <= net.prefix() && wide.contains(net.address()))
    };
    let mut lists = vec![("allow_recursion", node.recursion())];
    if node.encrypted_listener() {
        lists.push(("encrypted_allow_recursion", node.encrypted_recursion()));
    }
    let mut found = Vec::new();
    for (setting, list) in lists {
        for entry in list.entries() {
            if entry.sign == tadoru_core::Sign::Allow && !covered(&entry.net) {
                found.push((setting, entry.net));
            }
        }
    }
    found
}

/// The text of the info line of [`note`], apart so a test reads it.
fn line(before: Option<usize>, now: usize) -> Option<&'static str> {
    match (before, now) {
        (_, 0) => None,
        (Some(before), now) if now <= before => None,
        _ => Some(
            "these zones answer only the private and local ranges, because query_from is not \
             set. To answer other networks, set query_from in [zones] of server.toml, or in the \
             zone.toml of a zone",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;

    fn server(text: &str) -> config::Server {
        let raw: config::raw::Server = toml::from_str(text).expect("TOML");
        config::Server::validate(raw, std::path::Path::new("server.toml")).expect("a server.toml")
    }

    /// One zone of the operator, `home.example`, with the list `own` of `query_from` in its
    /// `zone.toml`, or none.
    pub(crate) fn zones(own: Option<&str>) -> zone::Zones {
        let mut text =
            String::from("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n");
        text.push_str("ns IN A 192.0.2.1\n");
        let zone = zone::Zone::read(
            zone::ZoneId::new("home").expect("an id"),
            dns_proto::Name::from_text("home.example").expect("a name"),
            &text,
        )
        .expect("a zone");
        let zone = match own {
            Some(net) => zone.with_overrides(zone::Overrides::new(
                None,
                None,
                Some(vec![dns_proto::IpNet::parse(net).expect("a range")]),
            )),
            None => zone,
        };
        zone::Zones::new(vec![zone], zone::Served::Locally).expect("one zone")
    }

    /// The line shows at a start with the default and a zone that takes it, and not where
    /// `[zones]` writes the list, the world or the default itself, nor where the zone names its
    /// own, nor with no zone. Breaks: read the list in force in place of the written flag, or
    /// count a zone with its own list.
    #[test]
    fn the_line_shows_while_a_zone_takes_the_default() {
        let none = zone::Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");
        assert_eq!(taking_default(&server(""), &zones(None)), 1);
        assert_eq!(taking_default(&server(""), &zones(Some("0.0.0.0/0"))), 0);
        assert_eq!(taking_default(&server(""), &none), 0);
        for written in [
            "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \"172.16.0.0/12\", \
             \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \"fc00::/7\"]\n",
        ] {
            assert_eq!(
                taking_default(&server(written), &zones(None)),
                0,
                "{written}"
            );
        }
        assert!(line(None, 1).is_some());
        assert!(line(None, 0).is_none());
    }

    pub(crate) fn node(text: &str) -> config::Node {
        let raw: config::raw::Node = toml::from_str(text).expect("TOML");
        config::Node::validate(raw, std::path::Path::new("node.toml")).expect("a node.toml")
    }

    /// A network of `allow_recursion` outside the default of `query_from` is named, with its
    /// setting: a routed IPv6 prefix of the house. So is one of `encrypted_allow_recursion`, the
    /// world of roaming clients, but only where an encrypted listener reads that list. The default
    /// lists, a private range and a deny entry are not. Breaks: compare the lists by their count,
    /// skip the encrypted list, or read it on a node with no encrypted listener.
    #[test]
    fn a_recursion_network_outside_the_default_is_named() {
        let lists = "allow_recursion = [\"192.168.1.0/24\", \"2001:db8:1234::/48\", \"!192.168.1.128/25\"]\n\
                     encrypted_allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n";
        let named = |text: &str| -> Vec<(&str, String)> {
            uncovered(&node(text))
                .into_iter()
                .map(|(setting, net)| (setting, net.to_string()))
                .collect()
        };
        assert_eq!(
            named(&format!("{lists}http_socket = true\n")),
            [
                ("allow_recursion", String::from("2001:db8:1234::/48")),
                ("encrypted_allow_recursion", String::from("0.0.0.0/0")),
                ("encrypted_allow_recursion", String::from("::/0")),
            ]
        );
        assert_eq!(
            named(lists),
            [("allow_recursion", String::from("2001:db8:1234::/48"))],
            "no encrypted listener reads the encrypted list"
        );
        assert!(uncovered(&node("")).is_empty(), "the default lists");
        assert!(
            uncovered(&node("http_socket = true\n")).is_empty(),
            "the default lists with an encrypted listener"
        );
    }

    /// A revision logs the line where more zones take the default than before, from none or from
    /// fewer, and not where the count stays or falls. The settings that ran before count by the
    /// list in force. Break: log at every revision.
    #[test]
    fn a_revision_logs_only_a_turn_into_the_default() {
        assert!(line(Some(0), 2).is_some());
        assert!(line(Some(1), 2).is_some(), "a rise");
        assert!(line(Some(2), 2).is_none());
        assert!(line(Some(3), 2).is_none());
        assert!(line(Some(2), 0).is_none());
        let world = pipeline::Settings {
            zones: std::sync::Arc::new(zones(None)),
            zone_query_from: vec![dns_proto::IpNet::parse("0.0.0.0/0").expect("a range")],
            ..pipeline::Settings::default()
        };
        assert_eq!(took_default(&world), 0);
        let default = pipeline::Settings {
            zones: std::sync::Arc::new(zones(None)),
            zone_query_from: config::zone_defaults::ZoneDefaults::default()
                .query_from()
                .to_vec(),
            ..pipeline::Settings::default()
        };
        assert_eq!(took_default(&default), 1);
    }
}
