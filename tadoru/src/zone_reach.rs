//! The line of the log while zones of the operator take the default of `query_from`, which holds
//! the private and local ranges alone. A server that answered the internet from its zones before
//! this build stops doing so at the upgrade, and this line is where an operator who never wrote the
//! setting reads why.

/// [`settings::zone_reach::taking_default`] for the settings that ran before a revision, which carry the list of
/// `[zones]` in force but not whether the file wrote it. The list in force counts: a revision
/// that keeps what those zones answer says nothing. So a `[zones]` that writes the default list
/// counts its zones here, where `config` counts none, and the log keeps this count.
pub(crate) fn took_default(settings: &pipeline::Settings) -> usize {
    if settings.zone_query_from != settings::zone_defaults::ZoneDefaults::default().query_from() {
        return 0;
    }
    settings::zone_reach::without_a_list(&settings.zones)
}

/// The lines, where `now` zones take the default. The info line at a start (`before` is `None`),
/// and at a revision where more zones take it than before; a revision that keeps the count says
/// nothing, so a change of another file adds no line. And at each start and each revision, a
/// warning for each network of `allow_recursion`, and of `encrypted_allow_recursion` where an
/// encrypted listener reads it, that the default does not hold whole: the server resolves for those
/// clients, and these zones refuse them, which is the surprise of an operator who widened the
/// recursion list and never wrote `query_from`. The words come from `config`, which lists the same
/// two kinds in the answers of a check and of a save.
pub(crate) fn note(before: Option<usize>, now: usize, node: &settings::Node, revision: u64) {
    if let Some(line) = settings::zone_reach::default_line(before, now) {
        tracing::info!(revision, zones = now, "{line}");
    }
    if now == 0 {
        return;
    }
    for (setting, net) in settings::zone_reach::uncovered(node) {
        tracing::warn!(
            revision,
            zones = now,
            %net,
            setting,
            "{}",
            settings::zone_reach::uncovered_words(setting, &net)
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;

    fn server(text: &str) -> settings::Server {
        let raw: settings::raw::Server = toml::from_str(text).expect("TOML");
        settings::Server::validate(raw, std::path::Path::new("server.toml")).expect("a server.toml")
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
        assert_eq!(
            settings::zone_reach::taking_default(&server(""), &zones(None)),
            1
        );
        assert_eq!(
            settings::zone_reach::taking_default(&server(""), &zones(Some("0.0.0.0/0"))),
            0
        );
        assert_eq!(settings::zone_reach::taking_default(&server(""), &none), 0);
        for written in [
            "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
            "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \"172.16.0.0/12\", \
             \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \"fc00::/7\"]\n",
        ] {
            assert_eq!(
                settings::zone_reach::taking_default(&server(written), &zones(None)),
                0,
                "{written}"
            );
        }
        assert!(settings::zone_reach::default_line(None, 1).is_some());
        assert!(settings::zone_reach::default_line(None, 0).is_none());
    }

    /// What `run` logs at the level of info and above, with no colour and no timestamp.
    fn logged(run: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};

        /// Somewhere to keep what was logged, so the test can read it.
        #[derive(Clone, Default)]
        struct Kept(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Kept {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buffer);
                Ok(buffer.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        crate::logging::registered_beside();
        let kept = Kept::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(kept.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
    }

    /// The lines of `note` are pinned whole, with their level, their target, their words and their
    /// fields: the info line at a start and at a rise of the count, no info line where the count
    /// stays, a warning for a network of `allow_recursion` and one of `encrypted_allow_recursion`
    /// where an encrypted listener reads it, and no line where no zone takes the default. The test
    /// was written and passed before the words moved into `config`. Breaks: a word of either text
    /// changed, a field dropped, or the info line where the count stays.
    #[test]
    fn the_lines_of_the_default_are_pinned_whole() {
        let info = " INFO tadoru::zone_reach: these zones answer only the private and local ranges, \
                    because query_from is not set. To answer other networks, set query_from in \
                    [zones] of server.toml, or in the zone.toml of a zone";
        let routed = node("allow_recursion = [\"192.168.1.0/24\", \"2001:db8:1234::/48\"]\n");
        assert_eq!(
            logged(|| note(None, 1, &routed, 3)),
            format!(
                "{info} revision=3 zones=1\n WARN tadoru::zone_reach: allow_recursion names \
                 2001:db8:1234::/48, which the default of query_from leaves out, so these zones \
                 refuse those clients. Write the networks that may ask the zones in query_from of \
                 [zones] in server.toml revision=3 zones=1 net=2001:db8:1234::/48 \
                 setting=\"allow_recursion\"\n"
            )
        );
        assert_eq!(
            logged(|| note(Some(0), 2, &node(""), 4)),
            format!("{info} revision=4 zones=2\n"),
            "a rise"
        );
        assert_eq!(
            logged(|| note(Some(2), 2, &node(""), 5)),
            "",
            "the count stays"
        );
        let roaming = node("encrypted_allow_recursion = [\"::/0\"]\nhttp_socket = true\n");
        assert_eq!(
            logged(|| note(Some(1), 1, &roaming, 6)),
            " WARN tadoru::zone_reach: encrypted_allow_recursion names ::/0, which the default of \
             query_from leaves out, so these zones refuse those clients. Write the networks that \
             may ask the zones in query_from of [zones] in server.toml revision=6 zones=1 net=::/0 \
             setting=\"encrypted_allow_recursion\"\n"
        );
        assert_eq!(logged(|| note(None, 0, &routed, 7)), "", "no zone takes it");
    }

    pub(crate) fn node(text: &str) -> settings::Node {
        let raw: settings::raw::Node = toml::from_str(text).expect("TOML");
        settings::Node::validate(raw, std::path::Path::new("node.toml")).expect("a node.toml")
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
            settings::zone_reach::uncovered(&node(text))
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
        assert!(
            settings::zone_reach::uncovered(&node("")).is_empty(),
            "the default lists"
        );
        assert!(
            settings::zone_reach::uncovered(&node("http_socket = true\n")).is_empty(),
            "the default lists with an encrypted listener"
        );
    }

    /// A revision logs the line where more zones take the default than before, from none or from
    /// fewer, and not where the count stays or falls. The settings that ran before count by the
    /// list in force. Break: log at every revision.
    #[test]
    fn a_revision_logs_only_a_turn_into_the_default() {
        assert!(settings::zone_reach::default_line(Some(0), 2).is_some());
        assert!(
            settings::zone_reach::default_line(Some(1), 2).is_some(),
            "a rise"
        );
        assert!(settings::zone_reach::default_line(Some(2), 2).is_none());
        assert!(settings::zone_reach::default_line(Some(3), 2).is_none());
        assert!(settings::zone_reach::default_line(Some(2), 0).is_none());
        let world = pipeline::Settings {
            zones: std::sync::Arc::new(zones(None)),
            zone_query_from: vec![dns_proto::IpNet::parse("0.0.0.0/0").expect("a range")],
            ..pipeline::Settings::default()
        };
        assert_eq!(took_default(&world), 0);
        let default = pipeline::Settings {
            zones: std::sync::Arc::new(zones(None)),
            zone_query_from: settings::zone_defaults::ZoneDefaults::default()
                .query_from()
                .to_vec(),
            ..pipeline::Settings::default()
        };
        assert_eq!(took_default(&default), 1);
    }
}
