use std::path::Path;

use super::*;

/// The sentinels of the tests: plain, and each spelt to pass for the words of serde, so a read of
/// the message that takes the wrong `, expected ` or the wrong end would repeat it.
const SENTINELS: [&str; 6] = [
    "tadoru-sentinel-dw",
    "x, expected tadoru-sentinel-dw",
    "x`, expected tadoru-sentinel-dw`, there are no variants",
    "tadoru-sentinel-dw`, there are no variants",
    "unknown field `tadoru-sentinel-dw`",
    "\"tadoru-sentinel-dw\\\" , expected u8",
];

/// The part of a sentinel that no words may hold.
const MARK: &str = "tadoru-sentinel-dw";

/// Each kind of fault that serde words has words of its own, built from the words of the type
/// alone, and every other message has [`OTHER_WORDS`]. A key that the type does not know, needs or
/// has twice keeps the words of serde. Break: the words of serde passed through, or the words of
/// the type read after the first `, expected `.
#[test]
fn each_kind_of_fault_has_its_words() {
    let cases = [
        (
            "invalid type: string \"x, expected y\", expected u32",
            "is a string where it takes a whole number from 0 to 4294967295",
        ),
        (
            "invalid type: integer `5`, expected a sequence",
            "is a whole number where it takes a list",
        ),
        (
            "invalid type: floating point `1.5`, expected a boolean",
            "is a number with a fraction where it takes true or false",
        ),
        (
            "invalid type: boolean `true`, expected a string",
            "is true or false where it takes a string",
        ),
        (
            "invalid type: sequence, expected struct ZoneDefaults",
            "is a list where it takes a table",
        ),
        (
            "invalid type: map, expected a date and time, such as 2026-10-01T18:00:00Z",
            "is a table or a date where it takes a date and time, such as 2026-10-01T18:00:00Z",
        ),
        (
            "invalid type: a date, expected true or false",
            "is a value of another type where it takes true or false",
        ),
        (
            "invalid value: integer `70000`, expected u16",
            "is outside what it takes: a whole number from 0 to 65535",
        ),
        (
            "invalid length 3, expected an array of length 2",
            "holds the wrong number of entries: it takes an array of length 2",
        ),
        (
            "unknown variant `x, expected z`, expected one of `allow`, `block`",
            "names a value that it does not take: it takes one of `allow`, `block`",
        ),
        (
            "unknown variant `x`, there are no variants",
            "names a value that it does not take",
        ),
    ];
    for (message, said) in cases {
        assert_eq!(words(message), format!("{said}. {NO_PART}"), "{message}");
    }
    for kept in [
        "unknown field `nosuch`, expected one of `a`, `b`",
        "unknown field `nosuch`, there are no fields",
        "missing field `name`",
        "duplicate field `name`",
    ] {
        assert_eq!(words(kept), kept);
    }
    for other in [
        "enabled is \"x\", and it takes true or false",
        "data did not match any variant of untagged enum Read",
        "invalid type: string \"x\"",
        "",
    ] {
        assert_eq!(words(other), OTHER_WORDS, "{other}");
    }
}

/// Types of each kind of setting, as the files hold them.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Kinds {
    number: Option<u32>,
    small: Option<u16>,
    flag: Option<bool>,
    text: Option<String>,
    list: Option<Vec<String>>,
    choice: Option<Choice>,
    table: Option<Inner>,
    pair: Option<[u8; 2]>,
    moment: Option<crate::raw::Moment>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Choice {
    Allow,
    Block,
}

#[derive(Debug, serde::Deserialize)]
struct Inner {
    size: u32,
}

/// Control of the types of the tests: a value of each kind of the right type decodes, as JSON and
/// as TOML, so each refusal below is one of its type. Break: a type that takes none of them.
#[test]
fn a_value_of_the_right_type_decodes() {
    let toml_text = "number = 1\nsmall = 2\nflag = true\ntext = \"a\"\nlist = [\"b\"]\n\
                     choice = \"block\"\ntable = { size = 3 }\npair = [4, 5]\n\
                     moment = 2026-10-01T18:00:00Z\n";
    let json_text = r#"{"number": 1, "small": 2, "flag": true, "text": "a", "list": ["b"],
        "choice": "allow", "table": {"size": 3}, "pair": [4, 5], "moment": "2026-10-01T18:00:00Z"}"#;
    for (kinds, choice) in [
        (toml::from_str::<Kinds>(toml_text).unwrap(), false),
        (serde_json::from_str::<Kinds>(json_text).unwrap(), true),
    ] {
        assert_eq!(
            (kinds.number, kinds.small, kinds.flag),
            (Some(1), Some(2), Some(true))
        );
        assert_eq!(kinds.text.as_deref(), Some("a"));
        assert_eq!(kinds.list, Some(vec![String::from("b")]));
        assert!(match kinds.choice {
            Some(Choice::Allow) => choice,
            Some(Choice::Block) => !choice,
            None => false,
        });
        assert_eq!(kinds.table.map(|table| table.size), Some(3));
        assert_eq!(kinds.pair, Some([4, 5]));
        assert_eq!(
            kinds.moment.map(|moment| moment.0).as_deref(),
            Some("2026-10-01T18:00:00Z")
        );
    }
}

/// A value of the wrong type of each kind of setting, with each sentinel in it, decoded as TOML
/// and as JSON: no words hold the sentinel, and each names its kind of fault, not
/// [`OTHER_WORDS`]. Break: the words of serde passed through (every case fails).
#[test]
fn no_value_of_a_wrong_type_shows_in_the_words() {
    for sentinel in SENTINELS {
        let quoted = serde_json::to_string(sentinel).unwrap();
        let values = [
            ("number", quoted.clone()),
            ("small", String::from("4242424242")),
            ("flag", quoted.clone()),
            ("text", format!("[{quoted}]")),
            ("list", quoted.clone()),
            ("choice", quoted.clone()),
            ("table", quoted.clone()),
            ("pair", format!("[{quoted}, {quoted}, {quoted}]")),
            ("moment", format!("[{quoted}]")),
        ];
        for (key, value) in values {
            let toml_text = format!("{key} = {value}\n");
            let error = toml::from_str::<Kinds>(&toml_text).expect_err(&toml_text);
            let json_text = format!("{{\"{key}\": {value}}}");
            let json_error = serde_json::from_str::<Kinds>(&json_text).expect_err(&json_text);
            let json_said = json_error.to_string();
            let json_message = json_said
                .split(" at line ")
                .next()
                .unwrap_or_default()
                .to_owned();
            for message in [error.message().to_owned(), json_message] {
                let said = words(&message);
                assert!(!said.contains(MARK), "{toml_text}: {said}");
                assert!(!said.contains("4242424242"), "{toml_text}: {said}");
                assert_ne!(said, OTHER_WORDS, "{toml_text}: {message}");
            }
        }
    }
}

/// A whole file of each kind with a value of the wrong type of each kind of setting is refused at
/// the place of the setting, and neither the words nor the refusal as it shows holds the sentinel:
/// a number, a list, a flag, a string, a table, an array of tables, a date, a number past its
/// range, a value of two shapes, and a date where a number goes. `enabled` of `blocking.toml`,
/// read by a reader of its own, names its kind of fault as the others do. Break: the words of the
/// decoder in `unparsable` (every case fails), or `enabled` with words of its own (its case
/// fails).
#[test]
fn a_whole_file_names_the_setting_and_not_the_value() {
    let zone = |rest: &str| format!("name = \"home.arpa\"\n{rest}");
    for sentinel in SENTINELS {
        let s = serde_json::to_string(sentinel).unwrap();
        let cases = [
            ("server.toml", format!("max_retries = {s}\n"), "max_retries"),
            ("server.toml", format!("forwarders = {s}\n"), "forwarders"),
            (
                "server.toml",
                format!("aggressive_nsec = {s}\n"),
                "aggressive_nsec",
            ),
            ("server.toml", format!("resolution = [{s}]\n"), "resolution"),
            ("server.toml", format!("zones = {s}\n"), "zones"),
            ("server.toml", format!("forward = {s}\n"), "forward"),
            (
                "server.toml",
                format!("[[negative_trust_anchor]]\nsuffix = \"a.example\"\nuntil = [{s}]\n"),
                "negative_trust_anchor[0].until",
            ),
            (
                "server.toml",
                String::from("edns_answer_payload = 4242424242424\n"),
                "edns_answer_payload",
            ),
            ("node.toml", format!("listen = {s}\n"), "listen"),
            (
                "node.toml",
                format!("exclude_ports = [{{ a = {s} }}]\n"),
                "exclude_ports",
            ),
            ("blocking.toml", format!("enabled = {s}\n"), "enabled"),
            (
                "blocking.toml",
                format!("refresh_hours = {s}\n"),
                "refresh_hours",
            ),
            ("clients.toml", format!("client = {s}\n"), "client"),
            (
                "server.toml",
                String::from("max_retries = 2026-10-01\n"),
                "max_retries",
            ),
            (
                "zones/home/zone.toml",
                zone(&format!("default_ttl = {s}\n")),
                "default_ttl",
            ),
        ];
        for (file, text, setting) in cases {
            let error = crate::check_file(Path::new(file), &text).expect_err(&text);
            assert_eq!(error.setting.as_deref(), Some(setting), "{text}: {error}");
            assert!(!error.to_string().contains(MARK), "{text}: {error}");
            assert!(!error.to_string().contains("4242424242"), "{text}: {error}");
            assert!(error.problem.ends_with(NO_PART), "{text}: {error}");
            if setting == "enabled" {
                assert_eq!(
                    error.problem,
                    format!("is a string where it takes true or false. {NO_PART}")
                );
            }
        }
    }
    let error = crate::check_file(Path::new("server.toml"), "max_retries = 2026-10-01\n")
        .expect_err("a date");
    assert!(
        error
            .problem
            .starts_with("is a table or a date where it takes"),
        "{error}"
    );
}

/// A whole number past what 64 bits hold is TOML, and the reader of the places refuses it, so a
/// file that holds one names no setting. Its refusal still has the fixed words of a decode and the
/// line, also for a value of the wrong type above it and for a value of transfers over TLS of a
/// wrong shape beside it, and repeats neither the number nor the value. Break: `unparsable` that
/// tells a syntax error by a read into `toml::Table`, which decodes each number (every case
/// fails).
#[test]
fn a_number_past_64_bits_passes_no_value() {
    const DIGITS: &str = "18446744073709551616";
    let s = format!("\"{MARK}\"");
    for text in [
        format!("max_retries = {DIGITS}\n"),
        format!("max_retries = {s}\nretention_days = 18446744073709551615\n"),
        format!(
            "retention_days = 18446744073709551615\n[[zones.transfer.allow]]\n\
             client_certificate = {s}\n"
        ),
    ] {
        let error = crate::check_file(Path::new("server.toml"), &text).expect_err(&text);
        assert_eq!(error.setting, None, "{text}: {error}");
        assert!(error.line.is_some(), "{text}: {error}");
        assert!(error.problem.ends_with(NO_PART), "{text}: {error}");
        assert!(!error.to_string().contains(MARK), "{text}: {error}");
        assert!(
            !error.to_string().contains("1844674407370955161"),
            "{text}: {error}"
        );
    }
}

/// A text that is not TOML keeps the words of the parser, which repeat no part of it, and a key
/// that the file does not know keeps the words of serde, which name the key. Control of the two
/// kinds of error that `unparsable` tells apart. Break: every error given the fixed words of a
/// decode, which drops the line of a syntax error's kind.
#[test]
fn a_text_that_is_not_toml_keeps_the_words_of_the_parser() {
    let text = format!("max_retries = \"{MARK}\n");
    let error = crate::check_file(Path::new("server.toml"), &text).expect_err(&text);
    assert!(!error.problem.ends_with(NO_PART), "{error}");
    assert!(!error.to_string().contains(MARK), "{error}");
    let text = "nosuch = 1\n";
    let error = crate::check_file(Path::new("server.toml"), text).expect_err(text);
    assert!(
        error.problem.starts_with("unknown field `nosuch`"),
        "{error}"
    );
}

/// A value decodes as its setting where its type is the setting's, and does not where it is of
/// another type, where the setting is unknown to the file or does not read as a key path, or where
/// the text is not TOML. A file whose settings this build does not read counts as decoded. Break:
/// `decodes` that takes an unknown field as decoded (the case of `nosuch` fails), that takes a
/// setting that does not read as decoded (the cases of `'a` and `max retries` fail), or that reads
/// a key path as one key (the case of `zones.default_ttl` fails).
#[test]
fn a_value_decodes_as_its_setting_or_not() {
    let server = Path::new("server.toml");
    let zone = Path::new("zones/home/zone.toml");
    for (path, setting, value, decoded) in [
        (server, "max_retries", "4", true),
        (server, "max_retries", "\"x\"", false),
        (server, "zones.default_ttl", "300", true),
        (server, "zones.default_ttl", "\"x\"", false),
        (server, "nosuch", "\"x\"", false),
        (server, "max_retries", "\"x", false),
        (server, "forward", "[{ suffix = \"a.example\" }]", true),
        (server, "forward", "[{ suffix = 5 }]", false),
        (zone, "default_ttl", "300", true),
        (zone, "default_ttl", "[\"x\"]", false),
        (Path::new("blocklists/x.txt"), "a", "\"x\"", true),
        (server, "'a", "\"x\"", false),
        (server, "max retries", "\"x\"", false),
        (Path::new("blocking.toml"), "enabled", "\"x\"", false),
        (Path::new("blocking.toml"), "enabled", "false", true),
    ] {
        assert_eq!(
            decodes(path, setting, value),
            decoded,
            "{setting} = {value}"
        );
    }
}
