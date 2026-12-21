use std::net::SocketAddr;
use std::path::Path;

use crate::error::ConfigError;
use crate::raw;
use crate::zone_defaults::ZoneDefaults;

/// A file that holds `[zones]` and nothing else.
#[derive(serde::Deserialize)]
struct File {
    zones: Option<raw::ZoneDefaults>,
}

/// `[zones]` with `notify` of `entries`, as TOML strings, read and checked.
fn read(entries: &[&str]) -> Result<ZoneDefaults, ConfigError> {
    let list: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    let text = format!("[zones]\nnotify = [{}]\n", list.join(", "));
    let file: File = toml::from_str(&text).unwrap();
    ZoneDefaults::validate(file.zones, Path::new("server.toml"))
}

/// The targets of a list that the check takes.
fn targets(entries: &[&str]) -> Vec<SocketAddr> {
    read(entries)
        .unwrap_or_else(|error| panic!("{entries:?}: {error}"))
        .notify()
        .targets()
        .to_vec()
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// Each entry that names no target is refused at its place, with words of its own that name a
/// secondary and never a resolver. The entry before it is a good one, so the place is
/// `zones.notify[1]` and not the first.
#[test]
fn each_entry_that_is_no_target_is_refused_at_its_place() {
    let cases: [(&str, &str); 16] = [
        ("0.0.0.0", "is every address rather than one"),
        ("::", "is every address rather than one"),
        ("[::ffff:0.0.0.0]:53", "is every address rather than one"),
        ("224.0.0.251", "is a multicast address"),
        ("[ff02::fb]:5353", "is a multicast address"),
        ("255.255.255.255", "is the broadcast address"),
        ("::ffff:255.255.255.255", "is the broadcast address"),
        ("192.0.2.54:0", "asks for port zero"),
        (
            "TLS://user:hunter2@192.0.2.54/hunter2?k=hunter2",
            "tls://192.0.2.54 is a URL",
        ),
        ("ns1.example.net", "is not an address"),
        ("192.0.2.53:53", "which the list already names"),
        ("::192.0.2.54", "in the old compatible IPv6 form"),
        ("[::224.0.0.251]:53", "is a multicast address"),
        ("::255.255.255.255", "is the broadcast address"),
        ("fe80::54", "is a link-local address with no link"),
        ("[fe80::54]:5300", "is a link-local address with no link"),
    ];
    for (entry, words) in cases {
        let error = read(&["192.0.2.53", entry]).unwrap_err();
        assert_eq!(
            error.setting.as_deref(),
            Some("zones.notify[1]"),
            "{entry}: {error}"
        );
        let problem = &error.problem;
        assert!(problem.contains(words), "{entry}: {problem}");
        assert!(problem.contains("secondary"), "{entry}: {problem}");
        assert!(!problem.contains("resolver"), "{entry}: {problem}");
        // A URL shows its scheme and its host alone.
        assert!(!problem.contains("hunter2"), "{entry}: {problem}");
    }
}

/// An entry twice is refused also where the second is the IPv6 form of the first, because both
/// read as one target. The control: the same address on another port is a second target.
#[test]
fn an_entry_twice_is_refused_in_either_form() {
    let error = read(&["192.0.2.53", "[::ffff:192.0.2.53]:53"]).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify[1]"), "{error}");
    assert!(
        error.problem.contains("which the list already names"),
        "{error}"
    );
    assert_eq!(
        targets(&["192.0.2.53", "192.0.2.53:5300"]),
        [at("192.0.2.53:53"), at("192.0.2.53:5300")]
    );
}

/// Seventeen entries are refused on the list, before any entry is read. Sixteen pass.
#[test]
fn a_list_holds_sixteen_entries() {
    let many: Vec<String> = (1..=17).map(|n| format!("192.0.2.{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let error = read(&many).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify"), "{error}");
    assert!(
        error
            .problem
            .contains("holds 17 entries, and a list notifies 16 secondaries at most"),
        "{error}"
    );
    assert_eq!(targets(&many[..16]).len(), 16);
}

/// The controls of the refusals: a loopback address, an IPv6 address with a port, and an IPv6
/// address without one each pass, in the order of the file. An entry with no port gets 53.
#[test]
fn a_loopback_address_and_an_ipv6_address_with_a_port_pass() {
    assert_eq!(
        targets(&[
            "127.0.0.1",
            "[2001:db8::53]:5300",
            "2001:db8::54",
            "[::1]:5399"
        ]),
        [
            at("127.0.0.1:53"),
            at("[2001:db8::53]:5300"),
            at("[2001:db8::54]:53"),
            at("[::1]:5399"),
        ]
    );
}

/// An IPv4 address in the old compatible IPv6 form is refused with the IPv4 address to write, with
/// a port and without one. The controls pass: `::1`, which is loopback, the mapped form, which
/// reads as IPv4, and a native IPv6 address.
#[test]
fn the_compatible_ipv6_form_is_refused_with_its_ipv4_address() {
    for entry in ["::192.0.2.54", "[::192.0.2.54]:5300"] {
        let error = read(&[entry]).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("zones.notify[0]"), "{error}");
        assert!(
            error
                .problem
                .ends_with("which no secondary listens on. Write 192.0.2.54"),
            "{entry}: {error}"
        );
    }
    assert_eq!(
        targets(&["::1", "::ffff:192.0.2.54", "2001:db8::54"]),
        [at("[::1]:53"), at("192.0.2.54:53"), at("[2001:db8::54]:53")]
    );
}

/// A link-local target keeps the number of its link, with a port and without one, so one address
/// on two links is two targets. The control: a global IPv6 address drops its scope, so `%2` and no
/// scope are still one target twice.
#[test]
fn a_link_local_target_keeps_its_link() {
    let held: Vec<String> = targets(&["[fe80::53%2]:53", "[fe80::53%3]:53", "fe80::54%2"])
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        held,
        ["[fe80::53%2]:53", "[fe80::53%3]:53", "[fe80::54%2]:53"]
    );
    let error = read(&["[2001:db8::53%2]:53", "[2001:db8::53]:53"]).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify[1]"), "{error}");
    assert!(
        error.problem.contains("which the list already names"),
        "{error}"
    );
}

/// An IPv4 address in its IPv6 form reads as the IPv4 address, with a port and without one.
#[test]
fn an_ipv4_address_in_its_ipv6_form_reads_as_ipv4() {
    assert_eq!(
        targets(&["::ffff:192.0.2.53", "[::ffff:192.0.2.54]:5300"]),
        [at("192.0.2.53:53"), at("192.0.2.54:5300")]
    );
}

/// No key and `notify = []` both notify nobody, and `GET /api/server` answers `[]` for either.
/// A list is answered in the order of the file, each entry with its port.
#[test]
fn the_list_is_answered_as_it_reads() {
    let none = ZoneDefaults::validate(None, Path::new("server.toml")).unwrap();
    assert!(none.notify().is_empty());
    assert_eq!(raw::ZoneDefaults::from(&none).notify, Some(Vec::new()));
    let empty = read(&[]).unwrap();
    assert!(empty.notify().is_empty());
    let two = read(&["192.0.2.53", "[2001:db8::53]:5300"]).unwrap();
    assert_eq!(
        raw::ZoneDefaults::from(&two).notify,
        Some(vec![
            String::from("192.0.2.53:53"),
            String::from("[2001:db8::53]:5300")
        ])
    );
}

/// NOTIFY goes out, and three files say so in the same words: the type of the setting, the
/// default `server.toml` and the manual page. No file says any more that it does not: those
/// three, the generated API page and the page of troubleshooting. The lines of each are joined, so
/// a wrap of the words does not hide them, and none says that three values of `[zones]` act.
/// Break: put back "sends no NOTIFY yet" in one of them.
#[test]
fn the_files_say_that_notify_goes_out() {
    const WORDS: &str = "A NOTIFY goes to each entry at a change of the serial and at each start";
    const GONE: [&str; 2] = ["sends no NOTIFY yet", "Three of them act"];
    let joined = |text: &str| -> String {
        text.lines()
            .map(|line| {
                line.trim_start()
                    .trim_start_matches("///")
                    .trim_start_matches("#:")
                    .trim()
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = |name: &str| {
        joined(&std::fs::read_to_string(root.join("../../manual/server").join(name)).unwrap())
    };
    let saying = [
        ("raw.rs", joined(include_str!("../raw.rs"))),
        (
            "server.toml",
            joined(crate::ConfigFile::Server.default_text()),
        ),
        ("manual/server/configuration.md", page("configuration.md")),
    ];
    for (file, text) in &saying {
        assert!(text.contains(WORDS), "{file} does not say {WORDS:?}");
    }
    let others = [
        ("manual/server/api.md", page("api.md")),
        (
            "manual/server/troubleshooting.md",
            page("troubleshooting.md"),
        ),
    ];
    for (file, text) in saying.iter().chain(&others) {
        for gone in GONE {
            assert!(!text.contains(gone), "{file} still says {gone:?}");
        }
    }
}

/// A `Set` of `zones.notify` that checks to the list of the file keeps the text, as `GET
/// /api/server` answers it: each entry with its port, and `[]` for the default file. The control:
/// another list is written.
#[test]
fn a_set_of_the_same_list_keeps_the_text() {
    let set = |text: &str, value: &str| {
        crate::edit::edit_text(
            Path::new("server.toml"),
            text,
            &crate::edit::Edit::Set {
                path: Path::new("server.toml"),
                setting: "zones.notify",
                value,
            },
        )
        .unwrap()
    };
    let text = "[zones]\nnotify = [\"192.0.2.53\", \"[2001:db8::53]:53\"]\n";
    assert_eq!(set(text, r#"["192.0.2.53:53", "[2001:db8::53]:53"]"#), text);
    let shipped = crate::ConfigFile::Server.default_text();
    assert_eq!(set(shipped, "[]"), shipped);
    let other = set(text, r#"["192.0.2.54"]"#);
    assert!(other.contains("notify = [\"192.0.2.54\"]"), "{other}");
}

/// The warnings of a revision.
mod warnings {
    use std::path::PathBuf;
    use tadoru_core::Revision;

    use dns_proto::{IpNet, Name};
    use zone::{NotifyTargets, Overrides, Zone, ZoneId, Zones};

    use super::at;
    use crate::node::Node;
    use crate::notify::{NotifyWarning, warnings};
    use crate::transfer::{Family, Listed};
    use crate::zone_defaults::ZoneDefaults;

    /// `[zones]` of `text`, checked.
    ///
    /// Where `text` names no `query_from`, `[zones]` gets every address, as the default was before
    /// it narrowed to the private ranges, so a target is refused by a rule or by a list that the
    /// test writes.
    fn table(text: &str) -> ZoneDefaults {
        let open = "query_from = [\"0.0.0.0/0\", \"::/0\"]\n";
        let text = match (text.contains("query_from"), text.strip_prefix("[zones]\n")) {
            (true, _) => text.to_owned(),
            (false, Some(rest)) => format!("[zones]\n{open}{rest}"),
            (false, None) => format!("[zones]\n{open}{text}"),
        };
        let raw: crate::raw::Server = toml::from_str(&text).unwrap();
        crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .unwrap()
            .zone_defaults()
            .clone()
    }

    /// `[zones]` whose rules let every address transfer, and whose `query_from` is every address,
    /// so no target is refused.
    fn open() -> ZoneDefaults {
        table("[[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\", \"::/0\"]\n")
    }

    /// `node.toml` with `outbound_addresses` of `sources`.
    fn node(sources: &[&str]) -> Node {
        let quoted: Vec<String> = sources.iter().map(|text| format!("{text:?}")).collect();
        let raw: crate::raw::Node =
            toml::from_str(&format!("outbound_addresses = [{}]\n", quoted.join(", "))).unwrap();
        Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    }

    /// The zone `id` at `id.example`, with `lines` after its SOA and NS, its own notify list of
    /// `targets` and its own `query_from` where given.
    fn zone(id: &str, lines: &str, targets: Option<&[&str]>, query_from: Option<&[&str]>) -> Zone {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.\n{lines}"
        );
        let notify = targets
            .map(|list| NotifyTargets::new(list.iter().map(|text| at(text)).collect()).unwrap());
        let query_from = query_from.map(|list| {
            list.iter()
                .map(|text| IpNet::parse(text).unwrap())
                .collect()
        });
        Zone::read(
            ZoneId::new(id).unwrap(),
            Name::from_text(&format!("{id}.example")).unwrap(),
            &text,
        )
        .unwrap()
        .with_overrides(Overrides::new(None, None, query_from).with_notify(notify))
    }

    fn set(zones: Vec<Zone>) -> Zones {
        Zones::new(zones, zone::Served::Upstream).unwrap()
    }

    fn id(text: &str) -> ZoneId {
        ZoneId::new(text).unwrap()
    }

    fn listed(targets: &[&str], more: usize) -> Listed<std::net::SocketAddr> {
        Listed {
            shown: targets.iter().map(|text| at(text)).collect(),
            more,
        }
    }

    /// The default of `query_from` holds the private ranges alone, so a public target that a rule
    /// allows still warns: its NOTIFY goes, and the transfer that follows is refused. A private
    /// target of the same rule warns nothing. Break: the world as the default.
    #[test]
    fn with_the_default_query_from_a_public_target_warns() {
        let raw: crate::raw::Server =
            toml::from_str("[[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n").unwrap();
        let defaults = crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .unwrap()
            .zone_defaults()
            .clone();
        let public = zone("home", "", Some(&["192.0.2.53:53"]), None);
        let found = warnings(&defaults, &Node::default(), &set(vec![public]));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].1.to_string().contains("its query_from"),
            "{}",
            found[0].1
        );
        let private = zone("home", "", Some(&["192.168.1.53:53"]), None);
        assert_eq!(
            warnings(&defaults, &Node::default(), &set(vec![private])),
            []
        );
    }

    /// A target that no rule allows warns, with the file of its list and its words. The control,
    /// a target that a rule allows, warns nothing. A zone turned off warns nothing either.
    #[test]
    fn a_target_that_no_rule_allows_warns() {
        let defaults = table("[[zones.transfer.allow]]\nfrom = [\"192.0.2.0/24\"]\n");
        let allowed = zone("home", "", Some(&["192.0.2.53:53"]), None);
        assert_eq!(
            warnings(&defaults, &Node::default(), &set(vec![allowed])),
            []
        );
        let found = warnings(
            &defaults,
            &Node::default(),
            &set(vec![zone("home", "", Some(&["198.51.100.53:53"]), None)]),
        );
        assert_eq!(
            found,
            [(
                PathBuf::from("zones/home/zone.toml"),
                NotifyWarning::Refused {
                    id: id("home"),
                    targets: listed(&["198.51.100.53:53"], 0),
                }
            )]
        );
        assert_eq!(
            found[0].1.to_string(),
            "zone home notifies 198.51.100.53:53, and its transfer rules or its query_from \
             refuse it"
        );
        let off = zone("home", "", Some(&["198.51.100.53:53"]), None).with_enabled(false);
        assert_eq!(warnings(&defaults, &Node::default(), &set(vec![off])), []);
    }

    /// A target outside the `query_from` of the zone warns, though a rule allows it. The control,
    /// a target inside it, warns nothing. A list of `[zones]` names `server.toml`.
    #[test]
    fn a_target_outside_query_from_warns() {
        let defaults = table(
            "[zones]\nnotify = [\"192.0.2.53\"]\n\
             [[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n",
        );
        let narrow: &[&str] = &["10.0.0.0/8"];
        let found = warnings(
            &defaults,
            &Node::default(),
            &set(vec![zone("home", "", None, Some(narrow))]),
        );
        assert_eq!(
            found,
            [(
                PathBuf::from("server.toml"),
                NotifyWarning::Refused {
                    id: id("home"),
                    targets: listed(&["192.0.2.53:53"], 0),
                }
            )]
        );
        let inside = zone("home", "", Some(&["10.0.0.53:53"]), Some(narrow));
        assert_eq!(
            warnings(&defaults, &Node::default(), &set(vec![inside])),
            []
        );
    }

    /// A zone with an ANAME and a list warns that it sends nothing, and nothing else. The same zone
    /// with no list warns nothing, and so does the same list with no ANAME.
    #[test]
    fn a_zone_with_an_aname_and_a_list_warns() {
        let aname = "@ IN ANAME lb.example.net.\n";
        let refused: &[&str] = &["198.51.100.53:53"];
        let closed = table("[zones]\n");
        let found = warnings(
            &closed,
            &node(&["2001:db8::10"]),
            &set(vec![zone("home", aname, Some(refused), None)]),
        );
        assert_eq!(
            found,
            [(
                PathBuf::from("zones/home/records.zone"),
                NotifyWarning::Aname { id: id("home") }
            )]
        );
        assert_eq!(
            found[0].1.to_string(),
            "zone home holds an ANAME, which no transfer carries, so it sends no NOTIFY"
        );
        assert_eq!(
            warnings(
                &closed,
                &Node::default(),
                &set(vec![zone("home", aname, None, None)])
            ),
            []
        );
        let plain = warnings(
            &open(),
            &Node::default(),
            &set(vec![zone("home", "", Some(refused), None)]),
        );
        assert_eq!(plain, []);
    }

    /// A list of 10 refused targets names 8 and counts 2.
    #[test]
    fn a_long_list_names_eight_and_counts_the_rest() {
        let ten: Vec<String> = (1..=10).map(|n| format!("198.51.100.{n}:53")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        let found = warnings(
            &table("[zones]\n"),
            &Node::default(),
            &set(vec![zone("home", "", Some(&ten), None)]),
        );
        assert_eq!(
            found[0].1,
            NotifyWarning::Refused {
                id: id("home"),
                targets: listed(&ten[..8], 2),
            }
        );
        assert_eq!(
            found[0].1.to_string(),
            "zone home notifies 198.51.100.1:53, 198.51.100.2:53, 198.51.100.3:53, \
             198.51.100.4:53, 198.51.100.5:53, 198.51.100.6:53, 198.51.100.7:53, \
             198.51.100.8:53 and 2 more, and its transfer rules or its query_from refuse them"
        );
    }

    /// The source rule. An IPv4 target with `outbound_addresses` that names IPv6 alone warns, with
    /// `node.toml`. The controls warn nothing: an IPv4 entry, an empty list, where the system picks
    /// the source, and a list of IPv6 then IPv4, whose second entry is the source. An IPv6 target
    /// with IPv4 alone warns for IPv6.
    #[test]
    fn a_target_of_a_family_with_no_source_warns() {
        let zones = set(vec![zone("home", "", Some(&["192.0.2.53:53"]), None)]);
        let found = warnings(&open(), &node(&["2001:db8::10"]), &zones);
        assert_eq!(
            found,
            [(
                PathBuf::from("node.toml"),
                NotifyWarning::NoSource {
                    id: id("home"),
                    family: Family::V4,
                    targets: listed(&["192.0.2.53:53"], 0),
                }
            )]
        );
        assert_eq!(
            found[0].1.to_string(),
            "zone home notifies 192.0.2.53:53, and outbound_addresses names no IPv4 address, so \
             no NOTIFY goes there"
        );
        for sources in [
            &["192.0.2.10"][..],
            &[][..],
            &["2001:db8::10", "192.0.2.10"][..],
        ] {
            assert_eq!(warnings(&open(), &node(sources), &zones), [], "{sources:?}");
        }
        let six = set(vec![zone(
            "home",
            "",
            Some(&["192.0.2.53:53", "[2001:db8::53]:53"]),
            None,
        )]);
        let found = warnings(&open(), &node(&["192.0.2.10"]), &six);
        assert_eq!(
            found,
            [(
                PathBuf::from("node.toml"),
                NotifyWarning::NoSource {
                    id: id("home"),
                    family: Family::V6,
                    targets: listed(&["[2001:db8::53]:53"], 0),
                }
            )]
        );
    }

    /// The warnings of NOTIFY are logged after those of transfers, under one bound of 64 lines a
    /// revision. 40 zones give 40 of each: 40 of transfers and 24 of NOTIFY are named, and one line
    /// counts the 16 others. The control: 32 zones give 64, and no line counts a rest.
    #[test]
    fn the_log_shares_one_bound_with_the_transfers() {
        // Every address of IPv4 can transfer each zone, which is one warning of transfers, and
        // each notifies an IPv6 secondary that no rule allows, which is one of NOTIFY.
        // Every address may ask the zones, so `query_from` adds no warning of its own.
        let raw: crate::raw::Server = toml::from_str(
            "[zones]\nnotify = [\"2001:db8::53\"]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
             [[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n",
        )
        .unwrap();
        let server = crate::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let logged = |count: usize| {
            let zones: Vec<Zone> = (0..count)
                .map(|at| zone(&format!("z{at}"), "", None, None))
                .collect();
            let snapshot = crate::Snapshot::new(
                Revision::new(2),
                Node::default(),
                server.clone(),
                crate::Blocking::default(),
                crate::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::new(set(zones)),
            );
            crate::zones::tests::logged(|| crate::transfer::log_warnings(&snapshot))
        };
        let forty = logged(40);
        assert_eq!(
            forty.matches("every address of IPv4").count(),
            40,
            "{forty}"
        );
        assert_eq!(forty.matches("notifies [2001:db8::53]:53").count(), 24);
        assert!(
            forty.contains(
                "16 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are not logged"
            ),
            "{forty}"
        );
        let thirty_two = logged(32);
        assert_eq!(thirty_two.matches("every address of IPv4").count(), 32);
        assert_eq!(thirty_two.matches("notifies [2001:db8::53]:53").count(), 32);
        assert!(!thirty_two.contains("more warnings"), "{thirty_two}");
    }
}

/// The text of `zones.notify` stays where both texts check to the same list, also beside a named
/// forwarder, whose route is the set's to judge. Break: check the text with `Server::validate`,
/// whose direct routes refuse the named entry, so the changed text is written.
#[test]
fn the_same_list_keeps_its_text_beside_a_named_forwarder() {
    let file = Path::new("/c/server.toml");
    let path = Path::new("server.toml");
    for forwarders in ["", "forwarders = [\"tls://dns.example\"]\n"] {
        let text = format!("{forwarders}[zones]\nnotify = [\"192.0.2.53\"]\n");
        let changed = format!("{forwarders}[zones]\nnotify = [\"192.0.2.53:53\"]\n");
        assert_eq!(
            super::kept(file, path, "zones.notify", &text, changed),
            text,
            "{forwarders}"
        );
    }
}

/// The warning of a wide `notify_from` of a secondary.
mod wide {
    use std::path::PathBuf;

    use dns_proto::{IpNet, Name};
    use zone::{Notifiers, Overrides, Zone, ZoneId, Zones};

    use crate::node::Node;
    use crate::notify::{NotifyWarning, warnings};
    use crate::zone_defaults::ZoneDefaults;

    /// `[zones]` with `notify_from` of `nets`, checked.
    fn table(nets: &[&str]) -> ZoneDefaults {
        let quoted: Vec<String> = nets.iter().map(|net| format!("{net:?}")).collect();
        let text = format!("[zones]\nnotify_from = [{}]\n", quoted.join(", "));
        let raw: crate::raw::Server = toml::from_str(&text).unwrap();
        crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .unwrap()
            .zone_defaults()
            .clone()
    }

    /// The secondary `corp` at `corp.example` with no copy, its primary `10.0.0.53`, and its own
    /// `notify_from` of `own` where given.
    fn secondary(own: Option<&[&str]>) -> Zone {
        let from = own.map(|nets| nets.iter().map(|net| IpNet::parse(net).unwrap()).collect());
        let notifiers = Notifiers::new(vec!["10.0.0.53:53".parse().unwrap()], from).unwrap();
        Zone::unloaded(
            ZoneId::new("corp").unwrap(),
            Name::from_text("corp.example").unwrap(),
        )
        .with_overrides(Overrides::default().with_notifiers(Some(notifiers)))
    }

    fn found(defaults: &ZoneDefaults, zone: Zone) -> Vec<(PathBuf, NotifyWarning)> {
        let zones = Zones::new(vec![zone], zone::Served::Upstream).unwrap();
        warnings(defaults, &Node::default(), &zones)
    }

    /// The ranges that the warnings of `found` name, as text.
    fn named(found: &[(PathBuf, NotifyWarning)]) -> Vec<String> {
        found
            .iter()
            .flat_map(|(_, warning)| match warning {
                NotifyWarning::Wide { ranges, .. } => ranges.shown.clone(),
                _ => Vec::new(),
            })
            .map(|net| net.to_string())
            .collect()
    }

    /// `0.0.0.0/0`, `10.0.0.0/8` and `2001:db8::/32` warn, in one warning of the `zone.toml`
    /// that names them, with its words. The controls, `192.0.2.0/24` and `2001:db8::/64`, warn
    /// nothing. Break: the bound of a transfer rule, `/8`, and `10.0.0.0/8` warns nothing.
    #[test]
    fn a_wide_notify_from_warns() {
        let defaults = ZoneDefaults::default();
        let wide = found(
            &defaults,
            secondary(Some(&[
                "0.0.0.0/0",
                "10.0.0.0/8",
                "2001:db8::/32",
                "192.0.2.0/24",
                "2001:db8::/64",
            ])),
        );
        assert_eq!(wide.len(), 1, "{wide:?}");
        assert_eq!(wide[0].0, PathBuf::from("zones/corp/zone.toml"));
        assert_eq!(named(&wide), ["0.0.0.0/0", "10.0.0.0/8", "2001:db8::/32"]);
        assert_eq!(
            wide[0].1.to_string(),
            "zone corp takes NOTIFY from 0.0.0.0/0, 10.0.0.0/8 and 2001:db8::/32, and every \
             address there can make this server answer a forged NOTIFY"
        );
        let narrow = found(
            &defaults,
            secondary(Some(&["192.0.2.0/24", "2001:db8::/64"])),
        );
        assert_eq!(narrow, []);
    }

    /// The edges: `/15` warns and `/16` does not for IPv4, and `/47` warns and `/48` does not for
    /// IPv6. Break: `<=` in place of `<`.
    #[test]
    fn the_edges_of_a_wide_range() {
        let defaults = ZoneDefaults::default();
        for (net, warns) in [
            ("10.0.0.0/15", true),
            ("10.0.0.0/16", false),
            ("2001:db8::/47", true),
            ("2001:db8::/48", false),
        ] {
            let warned = !found(&defaults, secondary(Some(&[net]))).is_empty();
            assert_eq!(warned, warns, "{net}");
        }
    }

    /// A secondary that names no list warns of the wide list of `[zones]` that it takes, in
    /// `server.toml`. Its own list in place of it warns nothing, and so does a secondary turned
    /// off. Break: read the list of the zone alone.
    #[test]
    fn a_wide_notify_from_of_zones_warns_through_each_secondary_that_takes_it() {
        let defaults = table(&["10.0.0.0/8"]);
        let taking = found(&defaults, secondary(None));
        assert_eq!(taking.len(), 1, "{taking:?}");
        assert_eq!(taking[0].0, PathBuf::from("server.toml"));
        assert_eq!(named(&taking), ["10.0.0.0/8"]);
        assert_eq!(found(&defaults, secondary(Some(&["10.0.0.0/24"]))), []);
        assert_eq!(found(&defaults, secondary(None).with_enabled(false)), []);
    }

    /// A primary takes no NOTIFY, so a wide list of `[zones]` beside it warns nothing.
    #[test]
    fn a_primary_takes_no_warning_of_notify_from() {
        let defaults = table(&["0.0.0.0/0"]);
        let primary = Zone::read(
            ZoneId::new("home").unwrap(),
            Name::from_text("home.example").unwrap(),
            "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.\n",
        )
        .unwrap();
        assert_eq!(found(&defaults, primary), []);
    }
}
