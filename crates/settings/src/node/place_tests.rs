//! The place of a refusal of one entry of an access list: `allow_recursion[2]`, `rate_bypass[1]`.

use super::*;

fn parse(text: &str) -> Result<Node, ConfigError> {
    let raw: raw::Node = toml::from_str(text).expect("the test wrote valid TOML");
    Node::validate(raw, Path::new("node.toml"))
}

/// The setting of the refusal of `text`.
fn setting_of(text: &str) -> Option<String> {
    parse(text).expect_err(text).setting
}

/// An entry that does not read names its index, in each list that reads entries: the two
/// functions `access_list` and `client_ranges`. Breaks: `access_list` naming the list alone;
/// `client_ranges` naming the list alone; an index counted from 1.
#[test]
fn an_entry_that_does_not_read_names_its_index() {
    for (text, setting) in [
        (
            r#"allow_recursion = ["10.0.0.0/8", "10.1.0.0/16", "nonsense"]"#,
            "allow_recursion[2]",
        ),
        (
            r#"encrypted_allow_recursion = ["nonsense"]"#,
            "encrypted_allow_recursion[0]",
        ),
        (r#"api_trust = ["nonsense"]"#, "api_trust[0]"),
        (r#"http_trust = ["10.0.0.1", "nonsense"]"#, "http_trust[1]"),
        (
            r#"rate_bypass = ["10.0.0.1", "nonsense"]"#,
            "rate_bypass[1]",
        ),
        (r#"ecs_trust = ["10.0.0.1", "nonsense"]"#, "ecs_trust[1]"),
        (
            r#"proxy_protocol_from = ["10.0.0.1", "10.0.0.2", "nonsense"]"#,
            "proxy_protocol_from[2]",
        ),
        // An entry in the mapped form, and one range twice in a list with no deny entry.
        (
            r#"rate_bypass = ["10.0.0.1", "::ffff:10.0.0.0/104"]"#,
            "rate_bypass[1]",
        ),
        (
            r#"rate_bypass = ["10.0.0.1", "10.0.0.0/8", "10.0.0.1"]"#,
            "rate_bypass[2]",
        ),
    ] {
        assert_eq!(setting_of(text).as_deref(), Some(setting), "{text}");
    }
}

/// Each case of `AccessProblem` but `DenyAlone` names its entry in the setting, with the index
/// of its entry. The list alone is named for `DenyAlone`. Breaks: the index of the first entry of
/// the pair; `DenyAlone` given an index.
#[test]
fn a_refusal_of_a_list_names_the_entry_or_the_list() {
    for setting in [
        "allow_recursion",
        "encrypted_allow_recursion",
        "api_trust",
        "http_trust",
    ] {
        for (entries, at) in [
            (r#""10.0.0.0/8", "::/0", "!::ffff:10.1.0.0/112""#, Some(2)),
            (r#""10.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8""#, Some(2)),
            (r#""10.0.0.0/8", "192.168.0.0/16", "!10.0.0.0/8""#, Some(2)),
            (r#""!10.1.0.0/16", "!192.168.0.0/16""#, None),
            (
                r#""10.0.0.0/8", "192.168.0.0/16", "!172.16.0.0/12""#,
                Some(2),
            ),
            (r#""10.0.0.0/8", "!10.1.2.0/24", "!10.1.0.0/16""#, Some(1)),
            (
                r#""10.0.0.0/8", "10.1.0.0/17", "!10.1.0.0/16", "10.1.128.0/17""#,
                Some(2),
            ),
        ] {
            let place = match at {
                Some(at) => format!("{setting}[{at}]"),
                None => setting.to_owned(),
            };
            assert_eq!(
                setting_of(&format!("{setting} = [{entries}]")),
                Some(place),
                "{setting} = [{entries}]"
            );
        }
    }
}

/// A rule of the whole list keeps the list alone: a list that holds every public address of a
/// family, and a list past its count. Breaks: an index made up for either rule.
#[test]
fn a_rule_of_the_whole_list_names_the_list_alone() {
    for text in [
        r#"api_trust = ["0.0.0.0/0"]"#,
        r#"http_trust = ["0.0.0.0/0"]"#,
        r#"proxy_protocol_from = ["0.0.0.0/0"]"#,
    ] {
        let setting = text.split(' ').next().unwrap();
        assert_eq!(setting_of(text).as_deref(), Some(setting), "{text}");
    }
    let entries: Vec<String> = (0..=MAX_ALLOW_RECURSION)
        .map(|at| format!("\"10.0.{at}.0/24\""))
        .collect();
    let text = format!("allow_recursion = [{}]", entries.join(", "));
    assert_eq!(setting_of(&text).as_deref(), Some("allow_recursion"));
}

/// `client_ranges` gives the index to the callers of the lists of the zones, on the place that
/// they give. Break: the index put on the `setting` of the callers, in place of `client_ranges`.
#[test]
fn the_lists_of_the_zones_take_the_index_of_client_ranges() {
    let entries = ["10.0.0.0/8".to_owned(), "nonsense".to_owned()];
    for place in ["zones.query_from", "query_from", "transfer.allow[0].from"] {
        let error = client_ranges(Path::new("server.toml"), place, &entries).expect_err(place);
        assert_eq!(error.setting, Some(format!("{place}[1]")));
    }
}

/// The other lists of client rules take no deny entry: `rate_bypass`,
/// `ecs_trust` and `query_from` of `[zones]` refuse an entry that starts with `!`.
#[test]
fn the_other_lists_of_client_rules_take_no_deny_entry() {
    for setting in ["rate_bypass", "ecs_trust"] {
        let error = parse(&format!(r#"{setting} = ["10.0.0.0/8", "!10.1.0.0/16"]"#))
            .expect_err(setting)
            .to_string();
        assert!(
            error.contains("!10.1.0.0/16 is not an address or a subnet"),
            "{setting}: {error}"
        );
    }
    let entries = ["10.0.0.0/8".to_owned(), "!10.1.0.0/16".to_owned()];
    let error = client_ranges(Path::new("server.toml"), "zones.query_from", &entries)
        .expect_err("a deny entry")
        .to_string();
    assert!(error.contains("is not an address or a subnet"), "{error}");
}
