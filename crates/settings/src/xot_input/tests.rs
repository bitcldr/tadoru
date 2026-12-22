use super::*;

/// Each place of a setting of transfers over TLS is known by its place, its setting and a value
/// that holds it, with an index and at depth in `member` and `group`. A setting that does not
/// read, and a value that does not read and names a key or holds an escape, count too. Each key
/// of [`KEYS`] is a key of a raw type. Controls: `transfer_timeout` and `zones.default_ttl`, a
/// value with no such key, and a value that does not read and names none. Break: an index kept
/// in `at_place` (`transfer.allow[0]` misses), or `transfer` matched as a prefix of a key
/// (`transfer_timeout` counts).
#[test]
fn the_places_of_xot_are_known() {
    for place in [
        "primary_pins",
        "primary_pins[2]",
        "primary_client_certificate",
        "transfer",
        "transfer.allow[0]",
        "transfer.allow[0].client_certificate[1]",
        "zones.transfer.allow[3].client_certificate",
        "member.transfer.allow[0]",
        "group[1].transfer.allow[0].client_certificate",
    ] {
        assert!(at_place(place), "{place}");
    }
    for place in [
        "transfer_timeout",
        "zones.default_ttl",
        "group[0]",
        "member",
        "allow[0]",
    ] {
        assert!(!at_place(place), "{place}");
    }
    for setting in [
        "primary_pins",
        "'primary_pins'",
        "\"primary_client_certificate\"",
        "'transfer'.allow",
        "zones.transfer.allow",
        "zones..",
        "a b",
    ] {
        assert!(at_setting(setting), "{setting}");
    }
    for setting in ["transfer_timeout", "zones.default_ttl", "member", "group"] {
        assert!(!at_setting(setting), "{setting}");
    }
    for value in [
        "[{ client_certificate = [\"a\"] }]",
        "{ transfer = { allow = [{ from = [\"10.0.0.0/8\"] }] } }",
        "[{ name = \"a\", transfer = \"S\" }]",
        "{ \"primary_pins\" = 1 }",
        "{ primary\\u005fpins = 1 }",
        "[{ client_certificate = [\"a\" ",
        "[{ \"primary\\u005fpins\" = 1 ",
    ] {
        assert!(in_value(value), "{value}");
    }
    for value in [
        "3600",
        "\"transfer\"",
        "[{ from = [\"10.0.0.0/8\"] }]",
        "[1, ",
        "{ a = ",
    ] {
        assert!(!in_value(value), "{value}");
    }
    let read = |text: &str| -> toml::Value { toml::from_str(text).unwrap() };
    assert!(in_toml(&read("[member]\nprimary_pins = [\"a\"]\n")));
    assert!(in_toml(&read(
        "[[group]]\nname = \"a\"\n[[group.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n"
    )));
    assert!(!in_toml(&read(
        "[member]\nname = \"transfer\"\nprimaries = [\"a\"]\n"
    )));
    let raw = include_str!("../raw.rs");
    for key in KEYS {
        assert!(raw.contains(&format!("pub {key}: Option<")), "{key}");
    }
}

/// A setting shows by its bare keys up to the setting of transfers over TLS, and stops before a
/// key that is not bare once read, so a quoted key that reads as a key with an index never shows
/// as one. A place keeps the keys of the files from the start, with an index only after a list,
/// once. Controls: a quoted key that reads as a bare key shows, and a place of keys of the files
/// stays whole. Breaks: the keys joined as they read (`member.zones[123].transfer`), or an index
/// kept after `zones` or a second index.
#[test]
fn a_setting_and_a_place_show_by_validated_keys() {
    for (setting, shown) in [
        ("member.'zones[123]'.transfer.x", "member"),
        ("member.\"a.zones[1]\".transfer", "member"),
        ("'transfer'.allow.x", "transfer.allow"),
        ("member.transfer.x", "member.transfer"),
        ("'a b'.transfer", UNREAD),
        ("zones.transfer.allow", "zones.transfer.allow"),
        ("default_ttl", "default_ttl"),
    ] {
        assert_eq!(shown_setting(setting), shown, "{setting}");
    }
    for (place, kept) in [
        (
            "zones.transfer.allow[0].from[1]",
            Some("zones.transfer.allow[0].from[1]"),
        ),
        (
            "zones.transfer.allow[0].from[1].x",
            Some("zones.transfer.allow[0].from[1]"),
        ),
        (
            "group[1].transfer.allow[0].client_certificate[2]",
            Some("group[1].transfer.allow[0].client_certificate[2]"),
        ),
        ("transfer.allow[0].S[1]", Some("transfer.allow[0]")),
        ("member.transfer.S", Some("member.transfer")),
        ("member.S.primary_pins", Some("member")),
        ("zones[123].transfer", None),
        ("member.zones[123].transfer", Some("member")),
        ("'zones'.transfer", None),
        ("group[S].transfer", None),
        ("primary_pins[3]", Some("primary_pins[3]")),
        ("primary_pins[3][4]", None),
        ("primary_client_certificate[0]", None),
        ("transfer.allow[x]", Some("transfer")),
        ("max_retries", None),
    ] {
        assert_eq!(kept_place(place).as_deref(), kept, "{place}");
    }
}

/// A refusal of an edit keeps an index of its place only where the editor found the place below
/// the setting, read as bare keys, so the walk of the value made the index. A place that is a copy
/// of the start of the raw setting, as the refusal of too many parts gives, holds the index that
/// the caller wrote, and shows the setting by the keys of its parse. Controls: a place inside the
/// value keeps its indexes, and a place of the setting itself shows it. Break: `withheld` that
/// keeps each place that differs from the setting.
#[test]
fn a_refusal_of_an_edit_keeps_an_index_that_the_walk_made() {
    let refused = |place: &str| {
        crate::error::ConfigError::invalid(std::path::Path::new("/c/server.toml"), place, "x")
    };
    for (setting, place, shown) in [
        (
            "zones.transfer.allow",
            "zones.transfer.allow[0].from[1]",
            Some("zones.transfer.allow[0].from[1]"),
        ),
        (
            "zones.transfer",
            "zones.transfer.allow[2]",
            Some("zones.transfer.allow[2]"),
        ),
        (
            "zones.transfer.allow",
            "zones.transfer.allow",
            Some("zones.transfer.allow"),
        ),
        (
            "zones.transfer.allow[98765].x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x",
            "zones.transfer.allow[98765].x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x...",
            Some(UNREAD),
        ),
        (
            "zones.transfer.allow.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.y",
            "zones.transfer.allow.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx...",
            Some("zones.transfer.allow"),
        ),
        (
            "'transfer'.allow",
            "'transfer'.allow[7]",
            Some("transfer.allow"),
        ),
        (
            "member.'zones[1]'.transfer",
            "member.zones[1].transfer[3]",
            Some("member"),
        ),
    ] {
        let error = withheld(refused(place), setting);
        assert_eq!(error.setting.as_deref(), shown, "{setting}");
        assert_eq!(error.problem, EDIT_WORDS, "{setting}");
    }
}
