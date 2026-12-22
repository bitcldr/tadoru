//! The condition `key` of a rule of transfers: its checks, and the warnings that read it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use tadoru_core::Revision;

use arc_swap::ArcSwap;
use dns_proto::Name;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};
use zone::{Overrides, TransferRules, Zone, ZoneId, Zones};

use super::{TransferWarning, Work, key_warnings, warnings_with};
use crate::zone_defaults::ZoneDefaults;

/// The two files that hold rules, with what comes before the rules and the name of a rule's table.
const FILES: [(&str, &str, &str); 2] = [
    ("server.toml", "", "zones.transfer.allow"),
    (
        "zones/home/zone.toml",
        "name = \"home.arpa\"\n",
        "transfer.allow",
    ),
];

/// The text of a file of `head` with one `[[table]]` block for each entry of `rules`.
fn text(head: &str, table: &str, rules: &[&str]) -> String {
    let mut text = head.to_string();
    for lines in rules {
        text.push_str(&format!("[[{table}]]\n{lines}"));
    }
    text
}

fn check(file: &str, text: &str) -> Result<(), crate::error::ConfigError> {
    crate::check_file(Path::new(file), text)
}

/// The rules of the `[transfer]` table of `lines`, each a block of `[[transfer.allow]]`, read by
/// the reader of the file.
fn rules(lines: &[&str]) -> TransferRules {
    let raw: crate::raw::Zone =
        toml::from_str(&text("name = \"home.arpa\"\n", "transfer.allow", lines)).unwrap();
    super::rules_of(
        Path::new("zones/home/zone.toml"),
        "transfer.allow",
        raw.transfer.as_ref(),
    )
    .unwrap()
    .unwrap()
}

/// The `[zones]` table whose `query_from` is every address, with the blocks of `lines`.
fn defaults(lines: &[&str]) -> ZoneDefaults {
    let head = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";
    let raw: crate::raw::Server =
        toml::from_str(&text(head, "zones.transfer.allow", lines)).unwrap();
    crate::Server::validate(raw, Path::new("server.toml"))
        .unwrap()
        .zone_defaults()
        .clone()
}

/// The zone `id`, with `records` after its SOA and NS, its own `query_from` where given, and its
/// own rules where given.
fn zone(id: &str, records: &str, query_from: Option<&[&str]>, own: Option<&[&str]>) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.example.\n{records}"
    );
    let query_from = query_from.map(|list| {
        list.iter()
            .map(|net| dns_proto::IpNet::parse(net).unwrap())
            .collect()
    });
    Zone::read(
        ZoneId::new(id).unwrap(),
        Name::from_text(&format!("{id}.example")).unwrap(),
        &text,
    )
    .unwrap()
    .with_overrides(Overrides::new(None, None, query_from).with_transfer(own.map(rules)))
}

fn set(zones: Vec<Zone>) -> Zones {
    Zones::new(zones, zone::Served::Upstream).unwrap()
}

fn warned(defaults: &ZoneDefaults, zones: &Zones) -> Vec<String> {
    warnings_with(defaults, zones, &mut Work::default())
        .into_iter()
        .map(|(_, warning)| warning.to_string())
        .collect()
}

/// A set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for name in names {
        let key = TsigKey::new(
            &Name::from_text(name).unwrap(),
            TsigAlgorithm::HmacSha256,
            &[7; 32],
        )
        .unwrap();
        keys.add(key).unwrap();
    }
    keys
}

/// Each refusal of `key` names its place and says what is wrong, in both files, through the check
/// that `tadoru config validate` and the write path run. Each has its control. Break: no check of
/// the root, or a duplicate in another case let through.
#[test]
fn each_refusal_of_a_key_names_its_place() {
    let long = format!("{}.example", vec!["a".repeat(60); 2].join("."));
    for (file, head, table) in FILES {
        let refused = |lines: &str| check(file, &text(head, table, &[lines])).unwrap_err();
        let cases: [(&str, String, &str); 7] = [
            ("", String::new(), "names no network, no key and no pin"),
            ("key = []\n", String::from(".key"), "names no key"),
            (
                "key = [\"a.example\", \"b.example\", \"c.example\", \"d.example\", \"e.example\", \
                 \"f.example\", \"g.example\", \"h.example\", \"i.example\"]\n",
                String::from(".key"),
                "holds 9 names, and a rule names 8 keys at most",
            ),
            (
                "key = [\"a.example\", \"a..b\"]\n",
                String::from(".key[1]"),
                "is not a domain name",
            ),
            (
                "key = [\"a.example\", \".\"]\n",
                String::from(".key[1]"),
                "a key name cannot be the root",
            ),
            (
                "key = [\"xfr.example\", \"XFR.Example.\"]\n",
                String::from(".key[1]"),
                "is named twice in this rule",
            ),
            (
                "from = []\nkey = [\"xfr.example\"]\n",
                String::from(".from"),
                "names no network",
            ),
        ];
        for (lines, under, words) in cases {
            let error = refused(lines);
            assert_eq!(
                error.setting.as_deref(),
                Some(format!("{table}[0]{under}").as_str()),
                "{file}: {lines}"
            );
            assert!(error.problem.contains(words), "{file}: {lines}: {error}");
        }
        let error = refused(&format!("key = [\"{long}\"]\n"));
        assert_eq!(
            error.setting.as_deref(),
            Some(format!("{table}[0].key[0]").as_str())
        );
        assert!(
            error
                .problem
                .contains("a key name takes at most 128 octets in wire format"),
            "{error}"
        );
        // The controls: 8 names, a key alone, a key with `from`, and a name of 128 octets.
        let eight = "key = [\"a.example\", \"b.example\", \"c.example\", \"d.example\", \
                     \"e.example\", \"f.example\", \"g.example\", \"h.example\"]\n";
        check(file, &text(head, table, &[eight])).expect("8 names");
        check(file, &text(head, table, &["key = [\"xfr.example.\"]\n"])).expect("a key alone");
        check(
            file,
            &text(
                head,
                table,
                &["from = [\"192.0.2.0/24\"]\nkey = [\"xfr.example\"]\n"],
            ),
        )
        .expect("both");
        let longest = format!("{}.ex", vec!["a".repeat(61); 2].join("."));
        assert_eq!(Name::from_text(&longest).unwrap().wire_len(), 128);
        check(
            file,
            &text(head, table, &[&format!("key = [\"{longest}\"]\n")]),
        )
        .expect("128");
    }
}

/// A rule of a key alone and a rule of both read, each name in lower case and in the order of the
/// file. Break: `from` still required, or the names kept in their case.
#[test]
fn a_rule_of_a_key_reads_with_its_names_in_lower_case() {
    let read = rules(&[
        "key = [\"XFR.Example.com.\", \"backup.example.com\"]\n",
        "from = [\"198.51.100.0/28\"]\nkey = [\"b.example\"]\n",
    ]);
    let names: Vec<Vec<String>> = read
        .rules()
        .iter()
        .map(|rule| rule.keys().iter().map(|key| key.to_string()).collect())
        .collect();
    assert_eq!(
        names,
        [
            vec!["xfr.example.com.", "backup.example.com."],
            vec!["b.example."]
        ]
    );
    assert!(read.rules()[0].networks().is_empty());
    assert_eq!(read.rules()[1].networks().len(), 1);
}

/// A rule of a whole family with `key` reaches the holders of the key alone, so it gives no
/// warning of a family. The same rule without `key` gives it. Break: the family warnings count the
/// rules with `key`.
#[test]
fn a_keyed_rule_of_a_whole_family_gives_no_warning_of_a_family() {
    let zones = set(vec![zone("home", "", None, None)]);
    let keyed = defaults(&["from = [\"0.0.0.0/0\"]\nkey = [\"xfr.example\"]\n"]);
    assert_eq!(warned(&keyed, &zones), Vec::<String>::new());
    let open = defaults(&["from = [\"0.0.0.0/0\"]\n"]);
    assert_eq!(
        warned(&open, &zones),
        ["zone home can be transferred by every address of IPv4"]
    );
}

/// The warning of `query_from` counts a rule with `from`, keyed or not, and leaves out a rule of a
/// key alone, which names no network. So does the warning of a zone below. Break: the keyed rule
/// left out, or the rule of a key alone read as every address.
#[test]
fn query_from_judges_the_networks_of_keyed_rules() {
    let narrow: &[&str] = &["192.0.2.0/24"];
    let of = |own: &[&str]| {
        warned(
            &defaults(&[]),
            &set(vec![zone("home", "", Some(narrow), Some(own))]),
        )
    };
    assert_eq!(
        of(&["from = [\"198.51.100.0/24\"]\nkey = [\"xfr.example\"]\n"]),
        ["zone home transfers to 198.51.100.0/24, and query_from refuses part of it"]
    );
    assert_eq!(of(&["key = [\"xfr.example\"]\n"]), Vec::<String>::new());
    // The zone below refuses a keyed network of the zone above, and not a key alone.
    let below = |own: &[&str]| {
        let above = zone("home", "", None, Some(own));
        let text = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.\n";
        let child = Zone::read(
            ZoneId::new("child").unwrap(),
            Name::from_text("child.home.example").unwrap(),
            text,
        )
        .unwrap()
        .with_overrides(Overrides::new(
            None,
            None,
            Some(vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()]),
        ));
        warned(&defaults(&[]), &set(vec![above, child]))
    };
    let keyed = below(&["from = [\"198.51.100.0/24\"]\nkey = [\"xfr.example\"]\n"]);
    assert!(
        keyed
            .iter()
            .any(|warning| warning.contains("zones below it refuse in part")),
        "{keyed:?}"
    );
    assert_eq!(below(&["key = [\"xfr.example\"]\n"]), Vec::<String>::new());
}

/// A zone that a key alone can transfer keeps the warnings of what it holds, such as an ANAME.
/// Break: the old skip of a zone whose rules reach no network.
#[test]
fn a_zone_of_a_key_alone_keeps_its_warnings() {
    let zones = set(vec![zone(
        "home",
        "@ IN ANAME ns.dynamic.test.\n",
        None,
        Some(&["key = [\"xfr.example\"]\n"]),
    )]);
    assert_eq!(
        warned(&defaults(&[]), &zones),
        ["zone home holds an ANAME, and no transfer carries it"]
    );
}

/// A name that the set does not hold warns once for each file that names it: `server.toml` first,
/// then each zone, a zone turned off too, at the place of its first rule and with no part of the
/// name. A name that the set holds, in another case, does not. Break: no read of the set, or one
/// warning for each rule.
#[test]
fn a_key_that_the_set_does_not_hold_warns_once_for_each_file() {
    let defaults = defaults(&[
        "key = [\"gone.example\"]\n",
        "from = [\"192.0.2.1\"]\nkey = [\"gone.example\", \"held.example\"]\n",
    ]);
    let zones = set(vec![
        zone(
            "home",
            "",
            None,
            Some(&["key = [\"HELD.example\", \"lost.example\"]\n"]),
        ),
        zone("off", "", None, Some(&["key = [\"lost.example\"]\n"])).with_enabled(false),
        zone("plain", "", None, None),
    ]);
    let held = keys(&["held.example"]);
    let said: Vec<(PathBuf, String)> = key_warnings(&defaults, &zones, &Default::default(), &held)
        .into_iter()
        .map(|(path, warning)| (path, warning.to_string()))
        .collect();
    assert_eq!(
        said,
        [
            (
                PathBuf::from("server.toml"),
                super::unheld_rule(None, "zones.transfer.allow[0].key[0]")
            ),
            (
                PathBuf::from("zones/home/zone.toml"),
                super::unheld_rule(
                    Some(&ZoneId::new("home").unwrap()),
                    "transfer.allow[0].key[1]"
                )
            ),
            (
                PathBuf::from("zones/off/zone.toml"),
                super::unheld_rule(
                    Some(&ZoneId::new("off").unwrap()),
                    "transfer.allow[0].key[0]"
                )
            ),
        ]
    );
    let every = keys(&["held.example", "gone.example", "lost.example"]);
    assert!(key_warnings(&defaults, &zones, &Default::default(), &every).is_empty());
}

/// The snapshot of revision `revision` with `zones`.
fn snapshot(revision: u64, zones: Zones) -> crate::Snapshot {
    crate::Snapshot::new(
        Revision::new(revision),
        crate::Node::default(),
        crate::Server::default(),
        crate::Blocking::default(),
        crate::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::new(zones),
    )
}

/// The warnings of a missing key come first, inside the one cap: 70 zones that each warn of their
/// transfers, and one missing key, log the line of the key and count the rest. Break: the key
/// warnings logged after the others, where the cap drops them.
#[test]
fn the_line_of_a_missing_key_is_never_the_one_that_the_cap_drops() {
    let mut zones: Vec<Zone> = (0..70)
        .map(|at| {
            zone(
                &format!("z{at}"),
                "",
                None,
                Some(&["from = [\"0.0.0.0/0\"]\n"]),
            )
        })
        .collect();
    zones.push(zone(
        "last",
        "",
        None,
        Some(&["key = [\"gone.example\"]\n"]),
    ));
    let snapshot = snapshot(2, set(zones));
    let held = keys(&[]);
    let logged = crate::zones::tests::logged(|| {
        super::log_revision_warnings(None, &snapshot, Some(&held));
    });
    let first = logged.lines().next().unwrap_or_default();
    assert!(
        first.contains("zone last names a TSIG key at transfer.allow[0].key[0]"),
        "{logged}"
    );
    assert_eq!(
        logged.matches(" WARN").count(),
        65,
        "64 and the count: {logged}"
    );
    assert!(
        logged.contains("more warnings about zone transfers"),
        "{logged}"
    );
}

/// The warnings of a revision read the key set after the store of the revision. A test step right
/// after the store takes the key out of the set, and the warning follows the set of that moment.
/// The control: with no step, the key is held and nothing warns. Break: the set read before the
/// store.
#[test]
fn the_warnings_of_a_revision_read_the_set_after_its_store() {
    let held = Arc::new(ArcSwap::from_pointee(keys(&["xfr.example"])));
    let live = crate::Live::new(snapshot(1, set(Vec::new())));
    live.serve_tsig_keys(Arc::clone(&held));
    let naming = |revision| {
        snapshot(
            revision,
            set(vec![zone(
                "home",
                "",
                None,
                Some(&["key = [\"xfr.example\"]\n"]),
            )]),
        )
    };
    let words = "zone home names a TSIG key at transfer.allow[0].key[0] that this server does not \
                 hold";
    let logged = crate::zones::tests::logged(|| live.publish(naming(2)));
    assert!(!logged.contains(words), "the control: {logged}");
    let removing = Arc::clone(&held);
    live.set_after_store_for_tests(Box::new(move || {
        removing.store(Arc::new(keys(&[])));
    }));
    let logged = crate::zones::tests::logged(|| live.publish(naming(3)));
    assert!(logged.contains(words), "{logged}");
    // A `Live` that serves no key set names no key.
    let none = crate::Live::new(snapshot(1, set(Vec::new())));
    let logged = crate::zones::tests::logged(|| none.publish(naming(2)));
    assert!(!logged.contains("names a TSIG key"), "{logged}");
}

/// The warning of a NOTIFY target takes a target that a rule of a key alone reaches: the
/// secondary signs. Break: the reach read as an unsigned client.
#[test]
fn a_notify_target_of_a_keyed_rule_is_reached() {
    let warned = |rule: &str| {
        let raw: crate::raw::Server = toml::from_str(&format!(
            "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nnotify = [\"192.0.2.53\"]\n\
             [[zones.transfer.allow]]\n{rule}"
        ))
        .unwrap();
        let server = crate::Server::validate(raw, Path::new("server.toml")).unwrap();
        let zones = set(vec![zone("home", "", None, None)]);
        crate::notify::warnings(server.zone_defaults(), &crate::Node::default(), &zones)
            .into_iter()
            .map(|(_, warning)| warning.to_string())
            .filter(|warning| warning.contains("refuse it"))
            .collect::<Vec<String>>()
    };
    assert_eq!(warned("key = [\"xfr.example\"]\n"), Vec::<String>::new());
    assert_eq!(
        warned("from = [\"192.0.2.53\"]\nkey = [\"xfr.example\"]\n"),
        Vec::<String>::new()
    );
    assert_eq!(
        warned("from = [\"198.51.100.1\"]\nkey = [\"xfr.example\"]\n").len(),
        1
    );
}

/// A key of a rule of transfers that the set does not hold warns at its place with its code, and
/// no part of its name, which reads as a name though it can be a key pasted into `key`: in
/// `server.toml` and in a `zone.toml`, in the list that the answers read and in the log of the
/// revision. The rules are read from the text, as a whole file and a hand edit give them. Control:
/// the words of a key of a rule of updates keep the name. Break: the name in the words of a rule
/// of transfers.
#[test]
fn a_missing_key_of_a_rule_of_transfers_repeats_no_part_of_its_name() {
    const S: &str = "s3ntinel-of-a-pasted-key";
    let defaults = defaults(&[&format!("key = [\"{S}.a\"]\n")]);
    let zones = set(vec![zone(
        "home",
        "",
        None,
        Some(&[
            "from = [\"192.0.2.1\"]\n",
            &format!("key = [\"held.example\", \"{S}.b\"]\n"),
        ]),
    )]);
    let held = keys(&["held.example"]);
    let warned = key_warnings(&defaults, &zones, &Default::default(), &held);
    let said: Vec<(String, crate::revision_warnings::WarningCode)> = warned
        .iter()
        .map(|(_, warning)| (warning.to_string(), warning.code()))
        .collect();
    assert_eq!(
        said,
        [
            (
                super::unheld_rule(None, "zones.transfer.allow[0].key[0]"),
                crate::revision_warnings::WarningCode::TransferUnheldKey
            ),
            (
                super::unheld_rule(
                    Some(&ZoneId::new("home").unwrap()),
                    "transfer.allow[1].key[1]"
                ),
                crate::revision_warnings::WarningCode::TransferUnheldKey
            ),
        ]
    );
    for (words, _) in &said {
        assert!(!words.contains(S), "{words}");
    }
    let snapshot = snapshot(2, zones);
    let listed = crate::revision_warnings::revision_warnings(None, &snapshot, Some(&held));
    assert!(!listed.is_empty());
    assert!(!format!("{listed:?}").contains(S), "{listed:?}");
    let logged = crate::zones::tests::logged(|| {
        super::log_revision_warnings(None, &snapshot, Some(&held));
    });
    assert!(logged.contains("transfer.allow[1].key[1]"), "{logged}");
    assert!(!logged.contains(S), "{logged}");
    // The control: the warning of a key of a rule of updates names it.
    let update = TransferWarning::UnheldKey {
        id: Some(ZoneId::new("home").unwrap()),
        key: Name::from_text(&format!("{S}.c")).unwrap(),
    };
    assert!(update.to_string().contains(S), "{update}");
}

/// `UnheldKey` names its zone, or `[zones]`.
#[test]
fn the_words_of_a_missing_key() {
    let key = Name::from_text("xfr.example.com").unwrap();
    let zone = TransferWarning::UnheldKey {
        id: Some(ZoneId::new("home").unwrap()),
        key: key.clone(),
    };
    assert_eq!(
        zone.to_string(),
        "zone home names the key xfr.example.com, which this server does not hold"
    );
    let server = TransferWarning::UnheldKey { id: None, key };
    assert!(
        server
            .to_string()
            .starts_with("[[zones.transfer.allow]] names the key")
    );
}
