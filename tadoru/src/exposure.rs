//! The warnings of a node whose lists let in more of the internet than an operator likely meant: a
//! listener of plain DNS at a global address, where `allow_recursion` allows a range that is not
//! global, and a list that holds every public address of a family. Each is logged at each start and
//! each revision, as the lines of the default of `query_from` are, so a revision that keeps the
//! lists says it again. `GET /api/health` lists the same, under `exposure`.
//!
//! The warning of a range that is not global names `recursion_private_on_global`. Off, the default,
//! such a source gets no recursion over UDP at the listener, so the line says what a client of the
//! range there needs. On, a forged source of it gets recursion, so the line says so.

use tadoru_core::exposure::exposures;

/// Log one warning for each exposure of `node`, under the revision that it runs.
pub(crate) fn note(node: &settings::Node, revision: u64) {
    let private_on_global = node.recursion_private_on_global();
    for found in exposures(node.listen(), node.recursion(), node.rate_bypass()) {
        let listener = found.listener().map(ToString::to_string);
        tracing::warn!(
            revision,
            setting = found.setting().setting(),
            range = %found.range(),
            listener,
            "{}",
            found.line(private_on_global)
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::zone_reach::tests::node;

    /// The warnings of the node of `text`, as their lines.
    fn lines(text: &str) -> Vec<String> {
        let node = node(text);
        exposures(node.listen(), node.recursion(), node.rate_bypass())
            .iter()
            .map(|found| found.line(node.recursion_private_on_global()))
            .collect()
    }

    /// What `run` logs at the level of a warning, with no colour and no timestamp.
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
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
    }

    /// The log of an exposure is one whole line: the level, the target, the words, and the fields
    /// `revision`, `setting`, `range` and `listener`, the last only where a listener is named. Each
    /// of the four texts is pinned whole: a private range with `recursion_private_on_global` on and
    /// off, an open resolver, and a bypass. Breaks: drop a field, log another text than the words
    /// of the case, swap the two texts of a private range, or log a bypass with a listener.
    #[test]
    fn each_exposure_logs_one_whole_line_with_its_fields() {
        let open = node("listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"0.0.0.0/0\"]\n");
        assert_eq!(
            logged(|| note(&open, 7)),
            " WARN tadoru::exposure: allow_recursion holds every public IPv4 address, and \
             1.2.3.4:53 is a global address, so this server resolves for any machine of the \
             internet there. Name your own networks in allow_recursion revision=7 \
             setting=\"allow_recursion\" range=0.0.0.0/0 listener=\"1.2.3.4:53\"\n"
        );
        let bypass = node("rate_bypass = [\"::/0\"]\n");
        assert_eq!(
            logged(|| note(&bypass, 8)),
            " WARN tadoru::exposure: rate_bypass holds every public IPv6 address, so no rate \
             limit holds any client. Name the machines that need no limit in rate_bypass \
             revision=8 setting=\"rate_bypass\" range=::/0\n"
        );
        let on = node("listen = [\"1.2.3.4:53\"]\nrecursion_private_on_global = true\n");
        let lines = logged(|| note(&on, 9));
        assert_eq!(lines.lines().count(), 5, "{lines}");
        assert_eq!(
            lines.lines().nth(1).unwrap_or_default(),
            " WARN tadoru::exposure: allow_recursion allows 10.0.0.0/8, which holds addresses that \
             are not global, and 1.2.3.4:53 is a global address. With recursion_private_on_global \
             = true, a machine of the internet can forge such a source over UDP and get recursion. \
             Drop UDP to port 53 from the addresses of 10.0.0.0/8 that are not global on the \
             outside interface, as \"A listener at a global address\" in \
             manual/server/configuration.md shows revision=9 setting=\"allow_recursion\" \
             range=10.0.0.0/8 listener=\"1.2.3.4:53\""
        );
        let off = node("listen = [\"1.2.3.4:53\"]\n");
        let lines = logged(|| note(&off, 10));
        assert_eq!(lines.lines().count(), 5, "{lines}");
        assert_eq!(
            lines.lines().nth(1).unwrap_or_default(),
            " WARN tadoru::exposure: allow_recursion allows 10.0.0.0/8, which holds addresses that \
             are not global, and 1.2.3.4:53 is a global address. Over UDP, such a source of \
             10.0.0.0/8 gets no recursion there, because a machine of the internet can forge it. \
             Where your own clients ask 1.2.3.4:53 from such a source, as over a VPN, set \
             recursion_private_on_global = true and drop UDP to port 53 from those addresses on \
             the outside interface, as \"A listener at a global address\" in \
             manual/server/configuration.md shows revision=10 setting=\"allow_recursion\" \
             range=10.0.0.0/8 listener=\"1.2.3.4:53\""
        );
    }

    /// A listener at a global address with the default list warns once for each range of the
    /// default of its family, and each line names the range, the address, that such a source gets
    /// no recursion there, the setting that a client of the range there needs, and the firewall
    /// rule with the port of the listener. An IPv6 listener gets the three ranges of IPv6.
    /// Breaks: warn once for the list, name no range, name no setting, read the ranges of the
    /// other family, or warn for a range that is global.
    #[test]
    fn a_global_listener_with_the_default_list_warns_for_each_private_range() {
        let four = lines("listen = [\"1.2.3.4:53\"]\n");
        let ranges = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ];
        assert_eq!(four.len(), ranges.len(), "{four:?}");
        for (line, range) in four.iter().zip(ranges) {
            assert_eq!(
                *line,
                format!(
                    "allow_recursion allows {range}, which holds addresses that are not global, \
                     and 1.2.3.4:53 is a global address. Over UDP, such a source of {range} gets \
                     no recursion there, because a machine of the internet can forge it. Where \
                     your own clients ask 1.2.3.4:53 from such a source, as over a VPN, set \
                     recursion_private_on_global = true and drop UDP to port 53 from those \
                     addresses on the outside interface, as \"A listener at a global address\" \
                     in manual/server/configuration.md shows"
                )
            );
        }
        let six = lines("listen = [\"[2606:4700::1]:5300\"]\n");
        assert_eq!(six.len(), 3, "{six:?}");
        for (line, range) in six.iter().zip(["::1", "fe80::/10", "fc00::/7"]) {
            assert!(
                line.starts_with(&format!(
                    "allow_recursion allows {range}, which holds addresses that are not \
                     global, and [2606:4700::1]:5300 is a global address"
                )) && line.contains("drop UDP to port 5300 from"),
                "{line}"
            );
        }
        assert_eq!(
            lines(
                "listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"8.8.0.0/16\", \"!8.8.8.0/24\"]\n"
            ),
            [""; 0],
            "a list of global ranges alone"
        );
    }

    /// With `recursion_private_on_global = true`, the same listener warns for the same ranges, and
    /// each line says that a forged source of the range gets recursion, with the firewall rule.
    /// Break: one text for both values of the setting.
    #[test]
    fn with_the_setting_on_the_warning_says_that_a_forged_source_gets_recursion() {
        let on = lines("listen = [\"1.2.3.4:53\"]\nrecursion_private_on_global = true\n");
        assert_eq!(on.len(), 5, "{on:?}");
        assert_eq!(
            on[1],
            "allow_recursion allows 10.0.0.0/8, which holds addresses that are not global, and \
             1.2.3.4:53 is a global address. With recursion_private_on_global = true, a machine \
             of the internet can forge such a source over UDP and get recursion. Drop UDP to port \
             53 from the addresses of 10.0.0.0/8 that are not global on the outside interface, as \
             \"A listener at a global address\" in manual/server/configuration.md shows"
        );
        assert!(
            on.iter().all(|line| line.contains("get recursion")),
            "{on:?}"
        );
        let off = lines("listen = [\"1.2.3.4:53\"]\n");
        assert!(
            off.iter()
                .all(|line| line.contains("gets no recursion there")),
            "{off:?}"
        );
    }

    /// The same node on a private address, on loopback, or on a documentation address says
    /// nothing, with the default list and with the whole internet in it. Break: warn for every
    /// listener, global or not.
    #[test]
    fn a_listener_that_is_not_global_does_not_warn() {
        for listen in [
            "192.168.1.2:53",
            "127.0.0.1:5300",
            "192.0.2.1:53",
            "[fd00::53]:53",
        ] {
            for list in ["", "allow_recursion = [\"0.0.0.0/0\", \"::/0\"]\n"] {
                assert_eq!(
                    lines(&format!("listen = [\"{listen}\"]\n{list}")),
                    [""; 0],
                    "{listen} {list}"
                );
            }
        }
    }

    /// `allow_recursion = ["0.0.0.0/0"]` warns once on a global listener, as an open resolver, and
    /// not for each private range that the whole family holds. It does not warn on `127.0.0.1`, nor
    /// on a global IPv6 listener, which the IPv4 list does not reach. Breaks: warn on loopback,
    /// warn for the other family, or warn for each private range too.
    #[test]
    fn a_recursion_list_of_every_address_warns_on_a_global_listener() {
        let list = "allow_recursion = [\"0.0.0.0/0\"]\n";
        assert_eq!(
            lines(&format!("listen = [\"1.2.3.4:53\"]\n{list}")),
            [
                "allow_recursion holds every public IPv4 address, and 1.2.3.4:53 is a global \
              address, so this server resolves for any machine of the internet there. Name your \
              own networks in allow_recursion"
            ]
        );
        assert_eq!(
            lines(&format!("listen = [\"127.0.0.1:53\"]\n{list}")),
            [""; 0]
        );
        assert_eq!(
            lines(&format!("listen = [\"[2606:4700::1]:53\"]\n{list}")),
            [""; 0]
        );
        // Two halves of the family are the same list written another way.
        assert_eq!(
            lines(
                "listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"0.0.0.0/1\", \"128.0.0.0/1\"]\n"
            )
            .len(),
            1
        );
    }

    /// A deny entry is never named. A list with a deny entry of a private range that no allow entry
    /// holds does not load, so the nearest list that loads is a wider allow entry with the deny
    /// inside it: it gives one line, for the allow entry alone. Break: read the deny entries as
    /// allow entries, which names `10.0.0.0/8` too.
    #[test]
    fn a_deny_entry_is_never_named() {
        let refused: settings::raw::Node = toml::from_str(
            "listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"!10.0.0.0/8\", \"8.8.0.0/16\"]\n",
        )
        .expect("TOML");
        assert!(settings::Node::validate(refused, std::path::Path::new("node.toml")).is_err());
        let lines = lines(
            "listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"0.0.0.0/1\", \"!10.0.0.0/8\"]\n",
        );
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("allow_recursion allows 0.0.0.0/1, which holds addresses"),
            "{lines:?}"
        );
    }

    /// `allow_recursion = ["::/0"]` on a global IPv6 listener gives exactly one line, about every
    /// public IPv6 address, with the range `::/0`. Break: give the range of the IPv4 family to a
    /// list that opens IPv6.
    #[test]
    fn a_recursion_list_of_every_ipv6_address_warns_once_with_its_family() {
        let node = node("listen = [\"[2606:4700::1]:53\"]\nallow_recursion = [\"::/0\"]\n");
        let found = exposures(node.listen(), node.recursion(), node.rate_bypass());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].range().to_string(), "::/0");
        assert_eq!(
            found[0].line(false),
            "allow_recursion holds every public IPv6 address, and [2606:4700::1]:53 is a global \
             address, so this server resolves for any machine of the internet there. Name your \
             own networks in allow_recursion"
        );
    }

    /// `rate_bypass = ["::/0"]` warns, whatever the listeners are, with no listener named, and a
    /// bypass of the house does not. Breaks: skip the bypass, read the IPv4 half alone, or warn for
    /// a bypass of private ranges.
    #[test]
    fn a_rate_bypass_of_every_address_warns() {
        assert_eq!(
            lines("rate_bypass = [\"::/0\"]\n"),
            [
                "rate_bypass holds every public IPv6 address, so no rate limit holds any client. \
              Name the machines that need no limit in rate_bypass"
            ]
        );
        assert_eq!(
            lines("rate_bypass = [\"10.0.0.0/8\", \"fd00::/8\"]\n"),
            [""; 0]
        );
        let node = node("rate_bypass = [\"0.0.0.0/0\", \"::/0\"]\n");
        let found = exposures(node.listen(), node.recursion(), node.rate_bypass());
        let ranges: Vec<String> = found
            .iter()
            .map(|found| found.range().to_string())
            .collect();
        assert_eq!(ranges, ["0.0.0.0/0", "::/0"]);
        assert!(found.iter().all(|found| found.listener().is_none()
            && found.setting() == tadoru_core::ExposedSetting::RateBypass
            && found.reason() == tadoru_core::ExposureReason::EveryPublicAddress));
    }
}
