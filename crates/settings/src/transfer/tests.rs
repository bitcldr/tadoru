use std::net::IpAddr;
use std::path::Path;

use zone::Requester;

use crate::error::ConfigError;

/// The two files that hold rules, with what comes before the rules and the name of a rule's table.
const FILES: [(&str, &str, &str); 2] = [
    ("server.toml", "", "zones.transfer.allow"),
    (
        "zones/home/zone.toml",
        "name = \"home.arpa\"\n",
        "transfer.allow",
    ),
];

/// The text of `file` with one rule per entry of `rules`, each the lines of its block.
fn text(head: &str, table: &str, rules: &[String]) -> String {
    let mut text = head.to_string();
    for lines in rules {
        text.push_str(&format!("[[{table}]]\n{lines}"));
    }
    text
}

/// A rule of `from`, the entries of which are written as given.
fn from(entries: &[&str]) -> String {
    let quoted: Vec<String> = entries.iter().map(|entry| format!("\"{entry}\"")).collect();
    format!("from = [{}]\n", quoted.join(", "))
}

/// `count` distinct networks of 10.0.0.0/8.
fn many(count: usize) -> Vec<String> {
    (0..count).map(|at| format!("10.{at}.0.0/16")).collect()
}

fn check(file: &str, text: &str) -> Result<(), ConfigError> {
    crate::check_file(Path::new(file), text)
}

fn ip(text: &str) -> Requester {
    Requester::new(text.parse::<IpAddr>().unwrap())
}

/// Each refusal of a rule names its place in the file and says what is wrong, in both files,
/// through the check that `tadoru config validate` and the write path run. Each has its control:
/// the same file one step inside the bound passes.
#[test]
fn each_refusal_of_a_rule_names_its_place() {
    for (file, head, table) in FILES {
        let ok = from(&["192.0.2.53"]);
        // At most 16 rules, counted before any rule is read.
        check(file, &text(head, table, &vec![ok.clone(); 16])).expect("16 rules");
        let refused = check(file, &text(head, table, &vec![ok.clone(); 17])).unwrap_err();
        assert_eq!(refused.setting.as_deref(), Some(table), "{file}");
        assert!(
            refused
                .problem
                .contains("holds 17 rules, and a file holds 16 at most"),
            "{file}: {refused}"
        );

        // A rule of no condition, at its own index, and one with an empty `from`.
        let refused = check(file, &text(head, table, &[ok.clone(), String::new()])).unwrap_err();
        assert_eq!(
            refused.setting.as_deref(),
            Some(format!("{table}[1]").as_str()),
            "{file}"
        );
        assert!(
            refused
                .problem
                .contains("names no network, no key and no pin"),
            "{refused}"
        );
        let refused = check(file, &text(head, table, &[from(&[])])).unwrap_err();
        assert_eq!(
            refused.setting.as_deref(),
            Some(format!("{table}[0].from").as_str())
        );
        assert!(refused.problem.contains("names no network"), "{refused}");

        // At most 64 entries in one rule.
        let entries = many(65);
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
        check(file, &text(head, table, &[from(&entries[..64])])).expect("64 entries");
        let refused = check(file, &text(head, table, &[from(&entries)])).unwrap_err();
        assert!(
            refused
                .problem
                .contains("holds 65 entries, and this file carries 64"),
            "{refused}"
        );

        // The forms of `query_from`: an entry that is no network, an IPv4 address or range in
        // the forms of IPv6, and one entry twice. `::/127` holds `::` and `::1` alone, and passes.
        check(file, &text(head, table, &[from(&["::/127"])])).expect("::/127");
        for (entry, words) in [
            ("192.0.2.0/33", "is not an address or a subnet"),
            ("::ffff:192.0.2.1", "writes an IPv4 address as an IPv6 one"),
            ("::/96", "::/96 or a range inside it"),
            ("::/100", "::/96 or a range inside it"),
        ] {
            let refused = check(file, &text(head, table, &[from(&[entry])])).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{table}[0].from[0]").as_str()),
                "{file}: {entry}"
            );
            assert!(refused.problem.contains(words), "{entry}: {refused}");
        }
        let refused = check(
            file,
            &text(head, table, &[from(&["192.0.2.53", "192.0.2.53"])]),
        )
        .unwrap_err();
        assert!(refused.problem.contains("is named twice"), "{refused}");

        // A key that a rule does not take is refused by the reader of the file, with its line,
        // at the place of the rule, in fixed words that repeat no key of it.
        let refused = check(
            file,
            &text(head, table, &[format!("{ok}note = \"secondary\"\n")]),
        )
        .unwrap_err();
        assert_eq!(refused.problem, crate::xot_input::WORDS, "{refused}");
        assert_eq!(
            refused.setting.as_deref(),
            Some(format!("{table}[0]").as_str())
        );
        assert!(refused.line.is_some(), "{refused}");
    }
}

/// A refusal of one entry of `from` or one name of `key` of a rule names its place and repeats no
/// part of the entry, in both files and in a profile of a secondary catalog zone, through the
/// check of a whole file: an entry that is no network, a mapped address, `::/96`, a range twice, a
/// name that does not read, and a name twice. Control: the rules of updates still name a key
/// twice. Break: the words of the reader of client lists, or the name in the words of a key twice.
#[test]
fn a_refusal_of_a_rule_repeats_no_entry() {
    const S: &str = "tadoru-sentinel-rule-7f3a";
    let catalog = (
        "zones/home/zone.toml",
        "name = \"catalog.example\"\nkind = \"secondary_catalog\"\nprimaries = [\"192.0.2.55\"]\n\
         member_names = [\"partner.example\"]\n[member]\n",
        "member.transfer.allow",
    );
    let twice = format!("{S}.example");
    for (file, head, table) in FILES.into_iter().chain([catalog]) {
        for (lines, at, words) in [
            (from(&[S]), "from[0]", "is not an address or a subnet"),
            (
                from(&["192.0.2.53", "::ffff:192.0.2.1"]),
                "from[1]",
                "writes an IPv4 address as an IPv6 one",
            ),
            (
                from(&["::/100"]),
                "from[0]",
                "is ::/96 or a range inside it",
            ),
            (
                from(&["192.0.2.53", "192.0.2.53/32"]),
                "from[1]",
                "is named twice in this rule",
            ),
            (
                format!("key = [\"a.example\", \"{S}..x\"]\n"),
                "key[1]",
                "is not a domain name",
            ),
            (
                format!("key = [\"{twice}\", \"{}\"]\n", twice.to_uppercase()),
                "key[1]",
                "is named twice in this rule, in some case",
            ),
        ] {
            let text = text(head, table, &[lines]);
            let refused = check(file, &text).unwrap_err();
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{table}[0].{at}").as_str()),
                "{text}"
            );
            assert!(refused.problem.contains(words), "{text}: {refused}");
            assert!(
                refused
                    .problem
                    .ends_with("This error repeats no part of the value"),
                "{refused}"
            );
            let shown = refused.to_string().to_lowercase();
            for part in [S, "192.0.2", "ffff", "::/100"] {
                assert!(!shown.contains(part), "{text}: {refused}");
            }
        }
    }
    let update = format!(
        "name = \"home.arpa\"\n[[update.allow]]\nkey = [\"{twice}\", \"{}\"]\n",
        twice.to_uppercase()
    );
    let refused = check("zones/home/zone.toml", &update).unwrap_err();
    assert!(refused.problem.contains(&twice), "{refused}");
}

/// The rules of `[zones]` read in the order of the file, and a client is allowed where one rule
/// allows it. With no table there is no rule, and loopback is refused too.
#[test]
fn the_rules_of_the_table_read_in_order() {
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, Path::new("server.toml")).unwrap()
    };
    let server = read(&text(
        "",
        "zones.transfer.allow",
        &[
            from(&["192.0.2.53", "2001:db8::53"]),
            from(&["198.51.100.0/28"]),
        ],
    ));
    let rules = server.zone_defaults().transfer();
    let written: Vec<Vec<String>> = rules
        .rules()
        .iter()
        .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
        .collect();
    assert_eq!(
        written,
        [
            vec!["192.0.2.53".to_string(), "2001:db8::53".to_string()],
            vec!["198.51.100.0/28".to_string()],
        ]
    );
    assert!(rules.allows(&ip("192.0.2.53")));
    assert!(rules.allows(&ip("198.51.100.7")));
    assert!(!rules.allows(&ip("203.0.113.1")));
    assert!(!rules.allows(&ip("127.0.0.1")));

    for none in [
        "",
        "[zones]\n",
        "[zones.transfer]\n",
        "[zones.transfer]\nallow = []\n",
    ] {
        let rules = read(none).zone_defaults().transfer().clone();
        assert!(rules.rules().is_empty(), "{none:?}");
        assert!(!rules.allows(&ip("127.0.0.1")), "{none:?}");
    }
}

/// A key of `[zones]` written below a `[[zones.transfer.allow]]` block is a key of that rule in
/// TOML, and the reader refuses it rather than letting the key act nowhere. Above the block, the
/// same key is a key of `[zones]`.
#[test]
fn a_key_below_the_rules_is_a_key_of_the_rule() {
    let above = "[zones]\nquery_from = [\"10.0.0.0/8\"]\n\
                 [[zones.transfer.allow]]\nfrom = [\"10.0.0.53\"]\n";
    check("server.toml", above).expect("query_from above the rules");
    let below = "[zones]\n[[zones.transfer.allow]]\nfrom = [\"10.0.0.53\"]\n\
                 query_from = [\"10.0.0.0/8\"]\n";
    let refused = check("server.toml", below).unwrap_err();
    assert_eq!(refused.problem, crate::xot_input::WORDS, "{refused}");
    assert_eq!(
        refused.setting.as_deref(),
        Some("zones.transfer.allow[0]"),
        "{refused}"
    );
}

/// `GET /api/server` answers the rules of `[zones]` as the file wrote them, in order, and `null`
/// for `zones.transfer` where there is no rule. The text of that answer reads back to the same
/// rules.
#[test]
fn the_server_settings_answer_the_rules() {
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, Path::new("server.toml")).unwrap()
    };
    let server = read(&text(
        "",
        "zones.transfer.allow",
        &[
            from(&["192.0.2.53", "2001:db8::53"]),
            from(&["198.51.100.0/28"]),
        ],
    ));
    let answer = serde_json::to_value(crate::raw::Server::from(&server)).unwrap();
    assert_eq!(
        answer["zones"]["transfer"],
        serde_json::json!({"allow": [
            {"from": ["192.0.2.53", "2001:db8::53"], "key": null, "encrypted": false,
             "client_certificate": null},
            {"from": ["198.51.100.0/28"], "key": null, "encrypted": false,
             "client_certificate": null},
        ]})
    );
    let again = toml::to_string(&crate::raw::Server::from(&server)).unwrap();
    assert_eq!(read(&again).zone_defaults(), server.zone_defaults());

    let none = serde_json::to_value(crate::raw::Server::from(&read(""))).unwrap();
    assert_eq!(none["zones"]["transfer"], serde_json::Value::Null);
}

mod warnings {
    use std::path::PathBuf;
    use tadoru_core::Revision;

    use dns_proto::{IpNet, Name};
    use zone::{Overrides, TransferRule, TransferRules, Zone, ZoneId, Zones};

    use super::super::{Coverage, Family, Listed, Refusing, TransferWarning, Work, warnings_with};
    use crate::zone_defaults::ZoneDefaults;

    pub(super) fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter()
            .map(|text| IpNet::parse(text).unwrap())
            .collect()
    }

    pub(super) fn rules(each: &[&[&str]]) -> TransferRules {
        TransferRules::new(
            each.iter()
                .map(|from| TransferRule::new(nets(from)).unwrap())
                .collect(),
        )
        .unwrap()
    }

    /// The `[zones]` table with `query_from` and the rules `each`.
    pub(super) fn defaults(query_from: &[&str], each: &[&[&str]]) -> ZoneDefaults {
        let quoted = |list: &[&str]| {
            let quoted: Vec<String> = list.iter().map(|net| format!("\"{net}\"")).collect();
            format!("[{}]", quoted.join(", "))
        };
        let mut text = format!("[zones]\nquery_from = {}\n", quoted(query_from));
        for from in each {
            text.push_str(&format!(
                "[[zones.transfer.allow]]\nfrom = {}\n",
                quoted(from)
            ));
        }
        let raw: crate::raw::Server = toml::from_str(&text).unwrap();
        crate::Server::validate(raw, std::path::Path::new("server.toml"))
            .unwrap()
            .zone_defaults()
            .clone()
    }

    /// The zone `id` at `apex`, with `lines` after its SOA and NS, its own `query_from` and its
    /// own rules where given.
    pub(super) fn zone(
        id: &str,
        apex: &str,
        lines: &str,
        query_from: Option<&[&str]>,
        own: Option<&[&[&str]]>,
    ) -> Zone {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.\n{lines}"
        );
        Zone::read(
            ZoneId::new(id).unwrap(),
            Name::from_text(apex).unwrap(),
            &text,
        )
        .unwrap()
        .with_overrides(
            Overrides::new(None, None, query_from.map(nets)).with_transfer(own.map(rules)),
        )
    }

    pub(super) fn set(zones: Vec<Zone>) -> Zones {
        Zones::new(zones, zone::Served::Upstream).unwrap()
    }

    pub(super) fn warned(defaults: &ZoneDefaults, zones: &Zones) -> Vec<TransferWarning> {
        warnings_with(defaults, zones, &mut Work::default())
            .into_iter()
            .map(|(_, warning)| warning)
            .collect()
    }

    fn id(text: &str) -> ZoneId {
        ZoneId::new(text).unwrap()
    }

    fn listed(list: &[&str]) -> Listed<IpNet> {
        Listed {
            shown: nets(list),
            more: 0,
        }
    }

    const EVERY: &[&str] = &["0.0.0.0/0", "::/0"];

    /// The rules of a zone, together, reach a whole family: in one rule or across rules, as the
    /// rules are OR'd. Each control is one step short of the family, or of the floor.
    #[test]
    fn a_rule_open_to_a_whole_family_warns() {
        let of = |each: &[&[&str]]| {
            warned(
                &defaults(EVERY, each),
                &set(vec![zone("home", "home.example", "", None, None)]),
            )
        };
        let whole = |family| TransferWarning::WholeFamily {
            id: id("home"),
            family,
        };
        let wide = |net: &str, family| TransferWarning::WideNetwork {
            id: id("home"),
            network: IpNet::parse(net).unwrap(),
            family,
        };
        assert_eq!(of(&[&["0.0.0.0/1", "128.0.0.0/1"]]), [whole(Family::V4)]);
        assert_eq!(
            of(&[&["0.0.0.0/1"], &["128.0.0.0/1"]]),
            [whole(Family::V4)],
            "the union of two rules"
        );
        assert_eq!(of(&[&["::/0"]]), [whole(Family::V6)]);
        assert_eq!(of(&[&["::/1"], &["8000::/1"]]), [whole(Family::V6)]);
        assert_eq!(
            of(&[&["0.0.0.0/1"]]),
            [wide("0.0.0.0/1", Family::V4)],
            "half a family"
        );
        assert_eq!(of(&[&["10.0.0.0/7"]]), [wide("10.0.0.0/7", Family::V4)]);
        assert_eq!(of(&[&["10.0.0.0/8"]]), [], "a /8 is the floor");
        assert_eq!(of(&[&["2000::/15"]]), [wide("2000::/15", Family::V6)]);
        assert_eq!(of(&[&["2001::/16"]]), [], "a /16 is the floor");
        assert_eq!(
            of(&[&["0.0.0.0/0", "2000::/15"]]),
            [whole(Family::V4), wide("2000::/15", Family::V6)]
        );
        assert_eq!(
            whole(Family::V4).to_string(),
            "zone home can be transferred by every address of IPv4"
        );
        assert_eq!(
            wide("2000::/15", Family::V6).to_string(),
            "zone home can be transferred by 2000::/15, a network wider than a /16 of IPv6"
        );
    }

    /// A network of a rule that the `query_from` of the zone does not hold whole warns, in each
    /// family. Two ranges that meet hold a network that neither holds alone. A zone with no list of
    /// its own is held to the list of `[zones]`.
    #[test]
    fn a_rule_past_query_from_warns() {
        let of = |rule: &[&str], list: &[&str]| {
            warned(
                &defaults(EVERY, &[rule]),
                &set(vec![zone("home", "home.example", "", Some(list), None)]),
            )
        };
        let past = |list: &[&str]| TransferWarning::PastQueryFrom {
            id: id("home"),
            networks: listed(list),
        };
        assert_eq!(
            of(&["10.0.0.0/8"], &["10.0.0.0/16"]),
            [past(&["10.0.0.0/8"])]
        );
        assert_eq!(of(&["10.0.0.0/8"], &["10.0.0.0/8"]), []);
        assert_eq!(of(&["10.0.0.0/8"], &["10.0.0.0/9", "10.128.0.0/9"]), []);
        assert_eq!(
            of(&["10.0.0.0/8"], &["10.0.0.0/9", "10.129.0.0/16"]),
            [past(&["10.0.0.0/8"])]
        );
        assert_eq!(
            of(&["2001:db8::/32"], &["2001:db8::/33"]),
            [past(&["2001:db8::/32"])]
        );
        assert_eq!(
            of(&["2001:db8::/32"], &["2001:db8::/33", "2001:db8:8000::/33"]),
            []
        );
        // An address of one family is never held by a range of the other.
        assert_eq!(of(&["192.0.2.53"], &["::/0"]), [past(&["192.0.2.53"])]);

        // The list of `[zones]` decides for a zone that names none.
        let inherited = warned(
            &defaults(&["10.0.0.0/16"], &[&["10.0.0.0/8"]]),
            &set(vec![zone("home", "home.example", "", None, None)]),
        );
        assert_eq!(inherited, [past(&["10.0.0.0/8"])]);
        assert_eq!(
            past(&["10.0.0.0/8"]).to_string(),
            "zone home transfers to 10.0.0.0/8, and query_from refuses part of it"
        );
    }

    /// A hosted zone below the zone, at a cut, below a cut that this server does not hold, or with
    /// no cut, whose `query_from` does not hold a network of the rules whole, warns in one line for
    /// the zone. A stopped zone below counts, and a zone turned off does not.
    #[test]
    fn a_rule_past_a_descendant_warns() {
        let parent = "lab IN NS ns.lab\nns.lab IN A 192.0.2.7\nedge IN NS ns.edge\n\
                      ns.edge IN A 192.0.2.8\n";
        let narrow: &[&str] = &["10.1.0.0/24"];
        let wide: &[&str] = &["10.0.0.0/8"];
        // Closed, so the zones below warn nothing of their own.
        let closed: &[&[&str]] = &[];
        let below = |list: &[&str]| {
            vec![
                zone("lab", "lab.example.com", "", Some(list), Some(closed)),
                zone("deep", "x.edge.example.com", "", Some(list), Some(closed)),
                zone("loose", "loose.example.com", "", Some(list), Some(closed)),
            ]
        };
        let of = |zones: Vec<Zone>| {
            let mut all = vec![zone("top", "example.com", parent, None, None)];
            all.extend(zones);
            warned(&defaults(EVERY, &[&["10.0.0.0/8"]]), &set(all))
        };
        let refusing = |ids: &[&str]| TransferWarning::PastDescendants {
            id: id("top"),
            below: Listed {
                shown: ids
                    .iter()
                    .map(|child| Refusing {
                        id: id(child),
                        networks: listed(&["10.0.0.0/8"]),
                    })
                    .collect(),
                more: 0,
            },
        };
        assert_eq!(of(below(narrow)), [refusing(&["lab", "deep", "loose"])]);
        assert_eq!(of(below(wide)), [], "each zone below holds the rule");

        // Turned off, a zone below does not count. Stopped, it does.
        let mut zones = below(wide);
        zones.push(
            zone("off", "off.example.com", "", Some(narrow), Some(closed)).with_enabled(false),
        );
        assert_eq!(of(zones), []);
        let mut all = vec![zone("top", "example.com", parent, None, None)];
        all.extend(below(wide));
        all.push(zone(
            "held",
            "held.example.com",
            "",
            Some(narrow),
            Some(closed),
        ));
        let stopped = set(all).with_stopped(&[(id("held"), std::sync::Arc::from("a test"))]);
        assert_eq!(
            warned(&defaults(EVERY, &[&["10.0.0.0/8"]]), &stopped),
            [refusing(&["held"])]
        );

        // IPv6, with two ranges below that meet as the control.
        let six = |list: &[&str]| {
            warned(
                &defaults(EVERY, &[&["2001:db8::/32"]]),
                &set(vec![
                    zone("top", "example.com", "", None, None),
                    zone("lab", "lab.example.com", "", Some(list), Some(closed)),
                ]),
            )
        };
        assert_eq!(six(&["2001:db8::/33", "2001:db8:8000::/33"]), []);
        assert_eq!(six(&["2001:db8::/33"]).len(), 1);
        assert_eq!(
            refusing(&["lab"]).to_string(),
            "zone top transfers to ranges that zones below it refuse in part, so the transfer is \
             refused there: lab (10.0.0.0/8)"
        );
    }

    /// A zone that no rule reaches warns nothing: one closed by `allow = []` under open rules of
    /// `[zones]`, a zone turned off, and the zones that this build serves itself. The control is
    /// the same zone open.
    #[test]
    fn a_zone_reached_by_no_rule_warns_nothing() {
        let open = defaults(EVERY, &[&["0.0.0.0/0"]]);
        let closed: &[&[&str]] = &[];
        assert_eq!(
            warned(
                &open,
                &set(vec![zone("home", "home.example", "", None, Some(closed))])
            ),
            []
        );
        assert_eq!(
            warned(
                &open,
                &set(vec![zone("home", "home.example", "", None, None)])
            )
            .len(),
            1
        );
        assert_eq!(
            warned(
                &open,
                &set(vec![
                    zone("home", "home.example", "", None, None).with_enabled(false)
                ])
            ),
            []
        );
        let built_in = Zones::new(Vec::new(), zone::Served::Locally).unwrap();
        assert!(
            built_in.iter().next().is_some(),
            "the set holds zones of its own"
        );
        assert_eq!(warned(&open, &built_in), []);
    }

    /// A long list names eight and counts the rest, and the zones below a zone are listed with four
    /// ranges each.
    #[test]
    fn a_long_list_names_eight_and_counts_the_rest() {
        let ten: Vec<String> = (0..10).map(|at| format!("10.{at}.0.0/16")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        let warnings = warned(
            &defaults(EVERY, &[&ten]),
            &set(vec![zone(
                "home",
                "home.example",
                "",
                Some(&["192.0.2.0/24"]),
                None,
            )]),
        );
        assert_eq!(
            warnings.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "zone home transfers to 10.0.0.0/16, 10.1.0.0/16, 10.2.0.0/16, 10.3.0.0/16, \
              10.4.0.0/16, 10.5.0.0/16, 10.6.0.0/16, 10.7.0.0/16 and 2 more, and query_from \
              refuses part of each"
            ]
        );

        let mut zones = vec![zone("top", "example.com", "", None, None)];
        let closed: &[&[&str]] = &[];
        for at in 0..10 {
            zones.push(zone(
                &format!("z{at}"),
                &format!("z{at}.example.com"),
                "",
                Some(&["192.0.2.0/24"]),
                Some(closed),
            ));
        }
        let warnings = warned(&defaults(EVERY, &[&ten[..6]]), &set(zones));
        let line = warnings.last().unwrap().to_string();
        assert!(
            line.ends_with(
                "z7 (10.0.0.0/16, 10.1.0.0/16, 10.2.0.0/16, 10.3.0.0/16 and 2 more) and 2 more"
            ),
            "{line}"
        );
    }

    /// A seeded generator, so a failure names a case that runs again.
    pub(super) struct Draw(u64);

    impl Draw {
        pub(super) fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        /// A network of a small window of a family: the low or the high end of IPv4 or of IPv6,
        /// with a prefix that keeps it inside the 64 addresses of the window.
        fn net(&mut self, window: usize) -> IpNet {
            let (six, high) = (window & 1 == 1, window & 2 == 2);
            let host = self.below(7) as u32;
            let offset = (self.below(64) as u128 >> host) << host;
            let (width, top) = match six {
                false => (32, u128::from(u32::MAX)),
                true => (128, u128::MAX),
            };
            let base = match high {
                false => 0,
                true => top - 63,
            };
            let first = base + offset;
            let address = match six {
                false => std::net::IpAddr::V4(std::net::Ipv4Addr::from(first as u32)),
                true => std::net::IpAddr::V6(std::net::Ipv6Addr::from(first)),
            };
            IpNet::new(address, (width - host) as u8).unwrap()
        }
    }

    /// `Coverage::holds` answers the question of `IpNet::union_covers` for one network, in both
    /// families and at both ends of each, on 20,000 drawn lists. Some cases only two ranges or more
    /// cover, and the test counts them, so the union is under test.
    #[test]
    fn coverage_holds_what_union_covers_holds() {
        let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
        let mut joined = 0;
        for _ in 0..20_000 {
            let window = draw.below(4) as usize;
            let count = draw.below(6) as usize;
            let mut list: Vec<IpNet> = (0..count).map(|_| draw.net(window)).collect();
            // Now and then a range of the other family, which holds nothing of this one.
            if draw.below(4) == 0 {
                list.push(draw.net(window ^ 1));
            }
            let net = draw.net(window);
            let coverage = Coverage::of(&list);
            let union = IpNet::union_covers(&list, &[net]);
            assert_eq!(coverage.holds(&net), union, "{list:?} and {net}");
            if union
                && !list
                    .iter()
                    .any(|outer| IpNet::union_covers(&[*outer], &[net]))
            {
                joined += 1;
            }
        }
        assert!(joined > 50, "only {joined} cases need a union");
        // The ends of each family.
        let every = Coverage::of(&nets(EVERY));
        for net in [
            "255.255.255.255",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "0.0.0.0",
            "::",
        ] {
            assert!(every.holds(&IpNet::parse(net).unwrap()), "{net}");
        }
    }

    /// The work of the largest legal set is bounded, for warnings that run once per revision. A
    /// zone searches its networks in its own list and in that of each zone below it, so the work
    /// grows with the zones above each zone. A name holds 127 labels at most (255 octets), so a
    /// zone has 126 zones above it at most. The largest sum takes 126 zones nested as `a`, `a.a`
    /// and so on, and the 74 left as zones of one octet of a label each below the deepest, at the
    /// deepest name. Each zone has 16 rules of 64 networks, 1,024 in all, and its own `query_from`
    /// of 64 entries. Each list becomes intervals once, so the builds are 200. The zone of the
    /// chain at depth d searches in 1 + (126 - d) + 74 lists, which is 201 - d, and each leaf in
    /// its own: 1,024 x ((200 + 199 + ... + 75) + 74) = 1,024 x (17,325 + 74) = 17,816,576 probes.
    /// Where every zone takes the list of `[zones]`, one list serves every zone: one build, and
    /// 1,024 probes per zone.
    #[test]
    fn the_work_of_the_largest_set_is_bounded() {
        let rule_nets: Vec<Vec<String>> = (0..16)
            .map(|rule| (0..64).map(|at| format!("10.{rule}.{at}.0/24")).collect())
            .collect();
        let rule_nets: Vec<Vec<&str>> = rule_nets
            .iter()
            .map(|rule| rule.iter().map(String::as_str).collect())
            .collect();
        let each: Vec<&[&str]> = rule_nets.iter().map(Vec::as_slice).collect();
        let lists: Vec<Vec<String>> = (0..200)
            .map(|zone| {
                (0..64)
                    .map(|at| format!("172.{}.{at}.0/24", zone % 200))
                    .collect()
            })
            .collect();
        let build = |own_lists: bool| {
            let mut zones = Vec::new();
            for depth in 1..=126usize {
                let apex = vec!["a"; depth].join(".");
                let list: Vec<&str> = lists[depth - 1].iter().map(String::as_str).collect();
                zones.push(zone(
                    &format!("chain-{depth}"),
                    &apex,
                    "",
                    own_lists.then_some(list.as_slice()),
                    Some(&each),
                ));
            }
            let deepest = vec!["a"; 126].join(".");
            for leaf in 0..74usize {
                let list: Vec<&str> = lists[126 + leaf].iter().map(String::as_str).collect();
                // One octet outside ASCII, so no two labels fold to one.
                let apex = format!("\\{:03}.{deepest}", 128 + leaf);
                assert_eq!(Name::from_text(&apex).unwrap().wire().len(), 255, "{apex}");
                zones.push(zone(
                    &format!("leaf-{leaf}"),
                    &apex,
                    "",
                    own_lists.then_some(list.as_slice()),
                    Some(&each),
                ));
            }
            set(zones)
        };
        let table = defaults(EVERY, &[]);
        let mut work = Work::default();
        warnings_with(&table, &build(true), &mut work);
        assert_eq!(
            work,
            Work {
                builds: 200,
                probes: 17_816_576
            }
        );
        let mut work = Work::default();
        warnings_with(&table, &build(false), &mut work);
        assert_eq!(
            work,
            Work {
                builds: 1,
                probes: 1_024 * 200
            }
        );
    }

    /// A zone with an ANAME that a rule reaches warns, naming its `records.zone`. The controls are
    /// the same zone closed, and a zone open with no ANAME.
    #[test]
    fn an_aname_that_a_rule_reaches_warns() {
        let open = defaults(EVERY, &[&["192.0.2.53"]]);
        let aname = "@ IN ANAME lb.example.net.\n";
        let found = warnings_with(
            &open,
            &set(vec![zone("home", "home.example", aname, None, None)]),
            &mut Work::default(),
        );
        assert_eq!(
            found,
            [(
                PathBuf::from("zones/home/records.zone"),
                TransferWarning::Aname { id: id("home") }
            )]
        );
        assert_eq!(
            found[0].1.to_string(),
            "zone home holds an ANAME, and no transfer carries it"
        );
        let closed: &[&[&str]] = &[];
        assert_eq!(
            warned(
                &open,
                &set(vec![zone(
                    "home",
                    "home.example",
                    aname,
                    None,
                    Some(closed)
                )])
            ),
            []
        );
        assert_eq!(
            warned(
                &open,
                &set(vec![zone("home", "home.example", "", None, None)])
            ),
            []
        );
    }

    /// A TXT record at `big.example.com.` whose data is `len` octets, as strings of 255 and the
    /// rest.
    fn txt(len: usize) -> String {
        let mut left = len;
        let mut strings = Vec::new();
        while left > 0 {
            let take = (left - 1).min(255);
            strings.push(format!("\"{}\"", "a".repeat(take)));
            left -= take + 1;
        }
        format!("big IN TXT {}\n", strings.join(" "))
    }

    /// The edge of a record too large for a transfer, by hand. The first message holds the header
    /// (12), the question at `example.com.` (13 + 4), an OPT record (11), the record and the room of
    /// the longest TSIG record (235). The record is its owner `big.example.com.` (17), its type,
    /// class, lifetime and length (10), and its data. So data of 65,233 octets fits 65,535, and
    /// 65,234 does not. `Pack` with that room gives the same verdict at both, and a record turned
    /// off with `;off` warns nothing. Break: the warning keeps no room for the TSIG record.
    #[test]
    fn a_record_past_any_message_warns() {
        let open = defaults(EVERY, &[&["192.0.2.53"]]);
        let of = |lines: &str| {
            warned(
                &open,
                &set(vec![zone("top", "example.com", lines, None, None)]),
            )
        };
        assert_eq!(of(&txt(65_233)), []);
        let found = of(&txt(65_234));
        assert_eq!(
            found,
            [TransferWarning::Oversized {
                id: id("top"),
                owner: Name::from_text("big.example.com").unwrap(),
                rtype: dns_proto::RecordType::TXT,
                more: 0,
            }]
        );
        assert_eq!(
            found[0].to_string(),
            "zone top holds a TXT record at big.example.com. too large for a transfer"
        );
        // Held to `Pack`: the same records, alone in a first message with an OPT record.
        for (len, fits) in [(65_233, true), (65_234, false)] {
            let zone = zone("top", "example.com", &txt(len), None, None);
            let record = zone
                .transfer_order()
                .find(|record| record.record_type() == dns_proto::RecordType::TXT)
                .unwrap();
            let edns = dns_proto::Edns::new(dns_proto::Edns::DEFAULT_PAYLOAD_SIZE);
            let mut alone = dns_proto::transfer::Pack::new(
                0,
                dns_proto::Question {
                    name: Name::from_text("example.com").unwrap(),
                    qtype: dns_proto::RecordType::AXFR,
                    qclass: dns_proto::Class::IN,
                },
                false,
                Some(&edns),
                dns_proto::Edns::DEFAULT_PAYLOAD_SIZE,
                235,
                std::iter::once(record),
            );
            assert_eq!(matches!(alone.next(), Some(Ok(_))), fits, "{len}");
        }
        let off = format!(";off {}", txt(65_469));
        assert_eq!(of(&off), [], "a record turned off is not transferred");
        let closed: &[&[&str]] = &[];
        assert_eq!(
            warned(
                &open,
                &set(vec![zone(
                    "top",
                    "example.com",
                    &txt(65_469),
                    None,
                    Some(closed)
                )])
            ),
            []
        );
    }

    /// A record of a file that `records.zone` includes is named by `records.zone`, because a zone
    /// keeps no file of a record. Two such records give one line that counts the second.
    #[test]
    fn a_record_of_an_included_file_names_records_zone() {
        let head = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.\n$INCLUDE big.zone\n";
        let included = format!("{}{}", txt(65_469), txt(65_469).replace("big", "large"));
        let mut files = zone::Files::one(head);
        files.insert("big.zone", &included);
        let zone = Zone::read_files(
            ZoneId::new("top").unwrap(),
            Name::from_text("example.com").unwrap(),
            &files,
        )
        .unwrap();
        let found = warnings_with(
            &defaults(EVERY, &[&["192.0.2.53"]]),
            &set(vec![zone]),
            &mut Work::default(),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, PathBuf::from("zones/top/records.zone"));
        assert!(
            found[0].1.to_string().ends_with(", and 1 more such record"),
            "{}",
            found[0].1
        );
    }

    /// The log of a revision writes 64 warnings about transfers one by one, and one line for the
    /// rest.
    #[test]
    fn the_log_of_a_revision_counts_what_it_does_not_name() {
        let zones: Vec<Zone> = (0..70)
            .map(|at| zone(&format!("z{at}"), &format!("z{at}.example"), "", None, None))
            .collect();
        let mut snapshot = crate::Snapshot::new(
            Revision::new(2),
            crate::Node::default(),
            crate::Server::default(),
            crate::Blocking::default(),
            crate::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::new(set(zones)),
        );
        let raw: crate::raw::Server = toml::from_str(
            "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
                 [[zones.transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n",
        )
        .unwrap();
        snapshot.server =
            crate::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let logged = crate::zones::tests::logged(|| super::super::log_warnings(&snapshot));
        assert_eq!(
            logged
                .matches("can be transferred by every address of IPv4")
                .count(),
            64,
            "{logged}"
        );
        assert!(
            logged.contains(
                "6 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are not logged one by one"
            ),
            "{logged}"
        );
        // The control: at the cap, no line counts a rest.
        let logged = crate::zones::tests::logged(|| {
            let mut fewer = snapshot.clone();
            let zones: Vec<Zone> = (0..64)
                .map(|at| zone(&format!("z{at}"), &format!("z{at}.example"), "", None, None))
                .collect();
            fewer.zones = std::sync::Arc::new(set(zones));
            super::super::log_warnings(&fewer);
        });
        assert_eq!(logged.matches("every address of IPv4").count(), 64);
        assert!(!logged.contains("more warnings"), "{logged}");
    }

    /// The path of a warning about rules is the file that holds them.
    #[test]
    fn a_warning_names_the_file_of_its_rules() {
        let open: &[&[&str]] = &[&["0.0.0.0/0"]];
        let paths: Vec<PathBuf> = warnings_with(
            &defaults(EVERY, open),
            &set(vec![
                zone("home", "home.example", "", None, None),
                zone("own", "own.example", "", None, Some(open)),
            ]),
            &mut Work::default(),
        )
        .into_iter()
        .map(|(path, _)| path)
        .collect();
        assert_eq!(
            paths,
            [
                PathBuf::from("server.toml"),
                PathBuf::from("zones/own/zone.toml")
            ]
        );
    }
}
