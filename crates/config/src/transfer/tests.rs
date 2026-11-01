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

        // A rule with no `from`, at its own index, and one with an empty `from`.
        let refused = check(file, &text(head, table, &[ok.clone(), String::new()])).unwrap_err();
        assert_eq!(
            refused.setting.as_deref(),
            Some(format!("{table}[1].from").as_str()),
            "{file}"
        );
        assert!(refused.problem.contains("names no network"), "{refused}");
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
                Some(format!("{table}[0].from").as_str()),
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

        // A key that a rule does not take, such as the `key` that `05-tsig.md` adds, is refused
        // by the reader of the file, with its line.
        let refused = check(
            file,
            &text(head, table, &[format!("{ok}key = \"secondary\"\n")]),
        )
        .unwrap_err();
        assert!(refused.problem.contains("unknown field `key`"), "{refused}");
    }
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
    assert!(
        refused.problem.contains("unknown field `query_from`"),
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
            {"from": ["192.0.2.53", "2001:db8::53"]},
            {"from": ["198.51.100.0/28"]},
        ]})
    );
    let again = toml::to_string(&crate::raw::Server::from(&server)).unwrap();
    assert_eq!(read(&again).zone_defaults(), server.zone_defaults());

    let none = serde_json::to_value(crate::raw::Server::from(&read(""))).unwrap();
    assert_eq!(none["zones"]["transfer"], serde_json::Value::Null);
}
