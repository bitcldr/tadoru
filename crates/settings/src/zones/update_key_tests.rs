//! The condition `key` of `[[update.allow]]`: its refusals, each at its place, the default of
//! `udp`, the cap of the rules with `key`, and the warning of a key that the set does not hold.
//! The refusals come first, each beside the rule that reads.

use std::path::PathBuf;

use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::*;

/// The policy of the zone `home.arpa` whose `zone.toml` holds `lines` after its name.
fn read(lines: &str) -> Result<Option<UpdatePolicy>, ConfigError> {
    let raw: raw::Zone = toml::from_str(&format!("name = \"home.arpa\"\n{lines}")).unwrap();
    policy_of(
        &raw,
        Path::new(META),
        &Name::from_text("home.arpa").unwrap(),
    )
}

/// The place of the refusal of `lines`.
fn refused(lines: &str) -> String {
    read(lines).unwrap_err().setting.unwrap_or_default()
}

/// One rule of `[[update.allow]]` of these lines, with the names and the types of a rule that
/// reads.
fn rule(lines: &str) -> String {
    format!("[[update.allow]]\n{lines}names = [\"*.home.arpa\"]\ntypes = [\"A\"]\n")
}

/// Each refusal of a rule of a key names its place: a rule with neither `from` nor `key`, an empty
/// `from` beside `key`, an empty `key`, nine keys, a name that does not read, a name twice, a range
/// of every address beside `key`, and a 17th rule with `key`. The control: a rule of a key alone
/// reads, its name in lower case. Breaks: a rule with neither is read, or `from = []` is read as no
/// `from` beside `key`.
#[test]
fn each_refusal_of_a_rule_of_a_key_names_its_place() {
    assert_eq!(refused(&rule("")), "update.allow[0]");
    assert_eq!(
        refused(&format!("{}{}", rule("key = [\"a.test\"]\n"), rule(""))),
        "update.allow[1]"
    );
    assert_eq!(
        refused(&rule("from = []\nkey = [\"a.test\"]\n")),
        "update.allow[0].from"
    );
    assert_eq!(refused(&rule("key = []\n")), "update.allow[0].key");
    let nine: Vec<String> = (0..9).map(|n| format!("\"k{n}.test\"")).collect();
    let nine = format!("key = [{}]\n", nine.join(", "));
    assert_eq!(refused(&rule(&nine)), "update.allow[0].key");
    assert_eq!(
        refused(&rule("key = [\"a.test\", \"a..test\"]\n")),
        "update.allow[0].key[1]"
    );
    assert_eq!(
        refused(&rule("key = [\"a.test\", \"A.TEST.\"]\n")),
        "update.allow[0].key[1]"
    );
    assert_eq!(refused(&rule("key = [\".\"]\n")), "update.allow[0].key[0]");
    assert_eq!(
        refused(&rule("from = [\"0.0.0.0/0\"]\nkey = [\"a.test\"]\n")),
        "update.allow[0].from"
    );
    let sixteen = rule("key = [\"a.test\"]\n").repeat(16);
    assert!(read(&sixteen).unwrap().is_some(), "16 rules of a key read");
    let past = format!("{sixteen}{}", rule("key = [\"a.test\"]\n"));
    assert_eq!(refused(&past), "update.allow[16]");
    let many = format!("{}{sixteen}", rule("from = [\"192.0.2.1\"]\n").repeat(20));
    assert!(
        read(&many).unwrap().is_some(),
        "rules by address have no cap"
    );

    let policy = read(&rule("key = [\"DHCP.Home.Arpa.\"]\n"))
        .unwrap()
        .expect("a policy");
    let only = &policy.rules()[0];
    assert!(only.networks().is_empty());
    assert_eq!(only.keys(), [Name::from_text("dhcp.home.arpa").unwrap()]);
    assert_eq!(only.keys()[0].to_string(), "dhcp.home.arpa.");
}

/// A rule of a key takes UDP unless it says not to, because the signature proves the sender. A rule
/// without `key` keeps `udp = false` unless set. Break: the default of `false` for a rule of a key.
#[test]
fn a_rule_of_a_key_takes_udp_by_default() {
    let udp = |lines: &str| read(&rule(lines)).unwrap().expect("a policy").rules()[0].udp();
    assert!(udp("key = [\"a.test\"]\n"));
    assert!(udp("from = [\"192.0.2.1\"]\nkey = [\"a.test\"]\n"));
    assert!(!udp("key = [\"a.test\"]\nudp = false\n"));
    assert!(!udp("from = [\"192.0.2.1\"]\n"));
    assert!(udp("from = [\"192.0.2.1\"]\nudp = true\n"));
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

/// A key that only a rule of updates names, and that the set does not hold, warns once for its
/// file. A key that a rule of transfers and a rule of updates of one file both name warns once,
/// at the place of the rule of transfers, which leaves out the name. A key that the set holds does
/// not warn. Break: the rules of updates are not read.
#[test]
fn a_key_of_the_rules_of_updates_that_the_set_lacks_warns_once() {
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let policy = read(&format!(
        "{}{}{}",
        rule("key = [\"gone.test\"]\n"),
        rule("key = [\"both.test\", \"gone.test\", \"held.test\"]\n"),
        rule("from = [\"192.0.2.1\"]\n"),
    ))
    .unwrap();
    let transfer = zone::TransferRules::new(vec![
        zone::TransferRule::with_keys(Vec::new(), vec![Name::from_text("both.test").unwrap()])
            .unwrap(),
    ])
    .unwrap();
    let home = Zone::read(
        ZoneId::new("home").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        records,
    )
    .unwrap()
    .with_overrides(zone::Overrides::new(None, None, None).with_transfer(Some(transfer)))
    .with_policy(policy);
    let zones = Zones::new(vec![home], zone::Served::Upstream).unwrap();
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let said: Vec<(PathBuf, String)> = crate::transfer::key_warnings(
        &defaults,
        &zones,
        &Default::default(),
        &keys(&["held.test"]),
    )
    .into_iter()
    .map(|(path, warning)| (path, warning.to_string()))
    .collect();
    let file = PathBuf::from("zones/home/zone.toml");
    assert_eq!(
        said,
        [
            (
                file.clone(),
                crate::transfer::unheld_rule(
                    Some(&ZoneId::new("home").unwrap()),
                    "transfer.allow[0].key[0]"
                )
            ),
            (
                file,
                String::from("zone home names the key gone.test, which this server does not hold")
            ),
        ]
    );
    let every = keys(&["held.test", "gone.test", "both.test"]);
    assert!(
        crate::transfer::key_warnings(&defaults, &zones, &Default::default(), &every).is_empty()
    );
}
