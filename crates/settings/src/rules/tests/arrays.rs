//! The arrays of tables of each file, by their dotted names, beside the other tests of the rules.

use super::*;

/// An array of tables inside a table of a file, such as `[[zones.transfer.allow]]`, is named by
/// `arrays_of` with its dotted name and the rules of its table, so the writer of blocks writes
/// it. `array_inside` gives it for the table that holds it, in any spelling of the key, so the
/// API refuses that table and names the array. `[update]` of `zone.toml` holds
/// `update.allow`, whose count no rule bounds: a zone holds any number of rules without `key`.
#[test]
fn each_array_inside_a_table_is_written_by_name() {
    assert!(
        zone_defaults::RULES
            .iter()
            .any(|rule| rule.setting == "zones.transfer"),
        "[zones] has no rule of its table of transfers"
    );
    assert!(
        raw::ZoneTransfer::RULES
            .iter()
            .any(|rule| rule.setting == "allow"
                && rule.limits.iter().any(|l| matches!(l, Limit::Tables(_)))),
        "[transfer] has no rule of its list"
    );
    // The arrays inside a table, by file: the table, the array and the rules of one entry.
    type Inside = (&'static str, &'static str, &'static [Rule]);
    let inner: [(&str, &[Inside]); 2] = [
        (
            "server.toml",
            &[(
                "zones.transfer",
                "zones.transfer.allow",
                raw::TransferAllow::RULES,
            )],
        ),
        (
            "zone.toml",
            &[
                ("transfer", "transfer.allow", raw::TransferAllow::RULES),
                ("update", "update.allow", raw::UpdateAllow::RULES),
            ],
        ),
    ];
    for (file, arrays) in inner {
        let written: Vec<(&str, &[Rule])> = arrays_of(Path::new(file))
            .iter()
            .filter(|array| array.setting.contains('.'))
            .map(|array| (array.setting, array.keys))
            .collect();
        let wanted: Vec<(&str, &[Rule])> = arrays
            .iter()
            .map(|(_, array, keys)| (*array, *keys))
            .collect();
        assert_eq!(written, wanted, "{file}");
        for (table, array, _) in arrays {
            assert_eq!(
                array_inside(Path::new(file), table).map(|array| array.setting),
                Some(*array),
                "{file} {table}"
            );
        }
    }
    let server = Path::new("server.toml");
    let zone = Path::new("zones/home/zone.toml");
    let named = |path, setting| array_named(path, setting).map(|array| array.setting);
    let held = |path, setting| array_inside(path, setting).map(|array| array.setting);
    // Every spelling of a key path names the same array or table.
    for setting in ["transfer", "\"transfer\"", "'transfer'", " transfer "] {
        assert_eq!(held(zone, setting), Some("transfer.allow"), "{setting}");
    }
    for setting in ["transfer.allow", "\"transfer\".allow", "'transfer'.'allow'"] {
        assert_eq!(named(zone, setting), Some("transfer.allow"), "{setting}");
        assert_eq!(held(zone, setting), None, "{setting}");
    }
    for setting in ["update", "'update'"] {
        assert_eq!(held(zone, setting), Some("update.allow"), "{setting}");
    }
    for setting in ["update.allow", "\"update\".allow"] {
        assert_eq!(named(zone, setting), Some("update.allow"), "{setting}");
        assert_eq!(held(zone, setting), None, "{setting}");
    }
    for setting in ["zones.transfer", "\"zones\".'transfer'"] {
        assert_eq!(
            held(server, setting),
            Some("zones.transfer.allow"),
            "{setting}"
        );
    }
    assert_eq!(
        named(server, "'zones'.transfer.allow"),
        Some("zones.transfer.allow")
    );
    // Controls: the table of another file, a sibling key, `[zones]` and the root hold none.
    for (path, setting) in [
        (server, "transfer"),
        (zone, "zones.transfer"),
        (server, "zones"),
        (server, "zones.notify"),
        (zone, "update.aging"),
        (server, "update"),
        (server, "forward"),
        (zone, "transfer.allow.from"),
    ] {
        assert_eq!(held(path, setting), None, "{setting}");
    }
    assert_eq!(named(server, "forward.suffix"), None);
    for file in ["node.toml", "blocking.toml", "clients.toml"] {
        for setting in ["transfer", "zones.transfer", "source", "client"] {
            assert_eq!(held(Path::new(file), setting), None, "{file} {setting}");
        }
    }
}

/// `arrays_of` names each setting whose rule is `Limit::Tables`, and no other, for each file
/// with rules, and the keys of each entry are the rules of its table.
#[test]
fn the_arrays_of_tables_are_the_settings_of_tables() {
    for (file, rules) in [
        ("server.toml", Server::RULES),
        ("node.toml", Node::RULES),
        ("blocking.toml", Blocking::RULES),
        ("clients.toml", crate::clients::RULES),
        ("zone.toml", &[][..]),
    ] {
        let ruled: Vec<&str> = rules
            .iter()
            .filter(|rule| rule.limits.iter().any(|l| matches!(l, Limit::Tables(_))))
            .map(|rule| rule.setting)
            .collect();
        // The arrays inside a table have a test of their own, above.
        let named: Vec<&str> = arrays_of(Path::new(file))
            .iter()
            .map(|array| array.setting)
            .filter(|setting| !setting.contains('.'))
            .collect();
        assert_eq!(named, ruled, "{file}");
    }
    let keys = |setting: &str| {
        arrays_of(Path::new("server.toml"))
            .iter()
            .find(|array| array.setting == setting)
            .map(|array| array.keys)
    };
    assert_eq!(keys("forward"), Some(raw::Forward::RULES));
    assert_eq!(
        keys("negative_trust_anchor"),
        Some(raw::NegativeTrustAnchor::RULES)
    );
    let keys = |setting: &str| {
        arrays_of(Path::new("blocking.toml"))
            .iter()
            .find(|array| array.setting == setting)
            .map(|array| array.keys)
    };
    assert_eq!(keys("source"), Some(raw::Source::RULES));
    assert_eq!(keys("block"), Some(raw::Entry::RULES));
    assert_eq!(keys("allow"), Some(raw::Entry::RULES));
    assert_eq!(keys("regex"), Some(raw::Regex::RULES));
    let keys = |setting: &str| {
        arrays_of(Path::new("clients.toml"))
            .iter()
            .find(|array| array.setting == setting)
            .map(|array| array.keys)
    };
    assert_eq!(keys("client"), Some(raw::Client::RULES));
    assert_eq!(keys("group"), Some(raw::Group::RULES));
}
