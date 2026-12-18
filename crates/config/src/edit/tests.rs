//! The edit of one setting in a text: the line endings, the depth of a name, the lines that an
//! `Unset` takes out, and the place where a `Set` writes a key, with its refusals.

use std::path::Path;

use super::*;

/// A file written with CRLF stays that way, and a file with no last newline
/// does not grow one. An edit that rewrote every line ending in the file would
/// show up as a change to every line in whatever the operator diffs it with.
#[test]
fn an_edit_keeps_the_line_endings_the_file_had() {
    let crlf = "#: prose\r\n\r\n# max_retries = 2\r\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        crlf,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(
        after,
        "#: prose\r\n\r\n max_retries = 4\r\n".replace(" max", "max")
    );

    let no_last_newline = "# max_retries = 2";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        no_last_newline,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(after, "max_retries = 4");
}

/// A setting of more parts than any file has is refused before the edit, for a `Set` and an
/// `Unset`, with its number of parts and the start of its name alone, on a stack of 2 MiB.
/// Without the refusal, the parser of `toml_edit` refuses a name of 81 parts or more with the
/// whole name in its words, and a `Set` of 80 parts writes 80 nested tables.
#[test]
fn a_setting_deeper_than_any_file_is_refused_before_the_edit() {
    let setting = vec!["a"; 100_000].join(".");
    let refusals = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let file = std::path::Path::new("server.toml");
            let path = Path::new("server.toml");
            let setting = setting.as_str();
            [
                Edit::Set {
                    path,
                    setting,
                    value: "1",
                },
                Edit::Unset { path, setting },
            ]
            .map(|edit| edit_text(file, "", &edit).unwrap_err().to_string())
        })
        .unwrap()
        .join()
        .unwrap();
    for why in refusals {
        assert!(why.contains("has 100000 parts"), "{why}");
        assert!(
            why.len() < 400,
            "the whole name is sent back: {} bytes",
            why.len()
        );
    }
    assert_eq!(parts_of("zones.retry"), 2);
    assert_eq!(parts_of("user.\"first.last\".role"), 3);
    assert_eq!(parts_of("'a.b'.c"), 2);
    assert_eq!(parts_of("\"a\\\".b\".c"), 2);
    let three = Edit::Set {
        path: Path::new("zones/home/zone.toml"),
        setting: "update.aging.refresh_interval",
        value: "\"7d\"",
    };
    let file = std::path::Path::new("zones/home/zone.toml");
    let text = "name = \"home.arpa\"\n";
    assert!(edit_text(file, text, &three).is_ok());
}

/// `MOST_SETTING_PARTS` is the most parts of a setting that a raw type of a file holds, by
/// its schema, nested tables followed and arrays not, and the rules hold none deeper. So a
/// deeper key that a file gains fails here rather than being refused at run time.
#[test]
fn most_setting_parts_is_the_deepest_setting_of_a_file() {
    use std::collections::BTreeMap;
    type Schemas = BTreeMap<String, serde_json::Value>;
    fn inner(value: &serde_json::Value, all: &Schemas) -> usize {
        if value.get("properties").is_some() {
            return depth(value, all);
        }
        if let Some(name) = value.get("$ref").and_then(serde_json::Value::as_str) {
            let name = name.trim_start_matches("#/components/schemas/");
            return all.get(name).map_or(0, |schema| depth(schema, all));
        }
        ["oneOf", "anyOf", "allOf"]
            .iter()
            .filter_map(|key| value.get(key).and_then(serde_json::Value::as_array))
            .flatten()
            .map(|value| inner(value, all))
            .max()
            .unwrap_or(0)
    }
    fn depth(schema: &serde_json::Value, all: &Schemas) -> usize {
        schema["properties"]
            .as_object()
            .into_iter()
            .flat_map(|properties| properties.values())
            .map(|property| 1 + inner(property, all))
            .max()
            .unwrap_or(0)
    }
    fn deepest<T: utoipa::ToSchema>() -> usize {
        let mut found = Vec::new();
        T::schemas(&mut found);
        let all: Schemas = found
            .into_iter()
            .map(|(name, schema)| (name, serde_json::to_value(schema).unwrap()))
            .collect();
        depth(&serde_json::to_value(T::schema()).unwrap(), &all)
    }
    let deepest = [
        deepest::<crate::raw::Server>(),
        deepest::<crate::raw::Node>(),
        deepest::<crate::raw::Blocking>(),
        deepest::<crate::raw::Zone>(),
        deepest::<crate::raw::Clients>(),
    ];
    assert_eq!(
        deepest.iter().max(),
        Some(&MOST_SETTING_PARTS),
        "{deepest:?}"
    );
    for rules in [
        crate::server::Server::RULES,
        crate::zone_defaults::RULES,
        crate::node::Node::RULES,
        crate::blocking::Blocking::RULES,
    ] {
        for rule in rules {
            let parts = toml_edit::Key::parse(rule.setting).unwrap().len();
            assert!(parts <= MOST_SETTING_PARTS, "{}", rule.setting);
        }
    }
}

/// `unset_in_text` takes the lines of the setting out and nothing else: the comment lines
/// above it stay, the comment after its value goes with it, and a value over several lines
/// goes whole. A setting at the top and at the bottom of a file, and a file of CRLF or with no
/// last newline, keep every other byte.
#[test]
fn an_unset_takes_out_the_lines_of_the_setting_alone() {
    let file = std::path::Path::new("server.toml");
    let unset = |text: &str, setting: &str| unset_in_text(file, text, setting, None).unwrap();
    // Comments above, and a comment after the value.
    assert_eq!(
        unset(
            "#: prose\n# why four\nmax_retries = 4 # tuned\nminimum_ttl = 60\n",
            "max_retries"
        ),
        "#: prose\n# why four\nminimum_ttl = 60\n"
    );
    // At the top of the file.
    assert_eq!(
        unset(
            "max_retries = 4\n# a note\nminimum_ttl = 60\n",
            "max_retries"
        ),
        "# a note\nminimum_ttl = 60\n"
    );
    // At the bottom, with and without a last newline, and before a table.
    assert_eq!(
        unset("# a note\nmax_retries = 4\n", "max_retries"),
        "# a note\n"
    );
    assert_eq!(
        unset("# a note\nmax_retries = 4", "max_retries"),
        "# a note\n"
    );
    assert_eq!(
        unset("max_retries = 4\n\n[zones]\nretry = 60\n", "max_retries"),
        "\n[zones]\nretry = 60\n"
    );
    // A value over several lines, CRLF, and a quoted key.
    assert_eq!(
        unset(
            "forwarders = [\n  \"1.1.1.1\", # one\n]\nmax_retries = 4\n",
            "forwarders"
        ),
        "max_retries = 4\n"
    );
    assert_eq!(
        unset("# c\r\n\"max_retries\" = 4\r\nb = 1\r\n", "max_retries"),
        "# c\r\nb = 1\r\n"
    );
    // A byte order mark in front of the first key stays.
    assert_eq!(
        unset("\u{feff}max_retries = 4\nb = 1\n", "max_retries"),
        "\u{feff}b = 1\n"
    );
    // A documented value over several lines comes back whole, and a commented line of the
    // file's own, spelt `#key =`, keeps the documented one out.
    let file_of = |text: &str, setting: &str, documented: &str| {
        unset_in_text(file, text, setting, Some(documented)).unwrap()
    };
    assert_eq!(
        file_of("a = [2]\n", "a", "# a = [\n#   1,\n# ]\n"),
        "# a = [\n#   1,\n# ]\n"
    );
    assert_eq!(
        file_of(
            "#max_retries = 2\nmax_retries = 4\n",
            "max_retries",
            "# max_retries = 2\n"
        ),
        "#max_retries = 2\n"
    );
    // A key of the same name in a table is not the key at the top, and stays.
    assert_eq!(unset("a = 1\n[x]\na = 2\n", "a"), "[x]\na = 2\n");
}

/// A file that does not hold the setting comes back byte for byte, also where a comment names
/// the setting: the default applies already, so the change is the configuration that runs. A
/// key of a table, a setting that is a table, and a file that does not read are refused, and
/// the file is not touched.
#[test]
fn an_unset_of_a_setting_that_is_not_there_or_not_a_value() {
    let file = std::path::Path::new("server.toml");
    for text in [
        "",
        "#: prose\n\n# max_retries = 2\n",
        "[zones]\nmax_retries = 4\n",
        "t = { max_retries = 4 }\n",
    ] {
        assert_eq!(
            unset_in_text(file, text, "max_retries", None).unwrap(),
            text
        );
    }
    // A key of a table that the file writes inline or as dotted keys goes out in place, and the
    // table stays, empty.
    for text in ["zones = { retry = 60 }\n", "zones.retry = 60\n"] {
        let after = unset_in_text(file, text, "zones.retry", None).unwrap();
        let read: toml::Table = toml::from_str(&after).unwrap();
        assert_eq!(
            read,
            toml::from_str::<toml::Table>("zones = {}").unwrap(),
            "{after}"
        );
    }
    for (text, setting, why) in [
        (
            "[[zones]]\nretry = 60\n",
            "zones.retry",
            "one [zones] table",
        ),
        ("[a.b.c]\nd = 1\n", "a.b.c.d", "deeper than two tables"),
        ("[a]\nb = 1\n", "a.b.c", "one [a.b] table"),
        ("[zones]\nretry = 60\n", "zones", "is a table"),
        ("[[forward]]\nsuffix = \"lan\"\n", "forward", "is a table"),
        ("zones.retry = 60\n", "zones", "is a table"),
        ("max_retries = \n", "max_retries", "content"),
    ] {
        let error = unset_in_text(file, text, setting, None).expect_err(setting);
        assert!(error.to_string().contains(why), "{setting}: {error}");
    }
}

/// The property of `unset_in_text` over many files made from a seed: lines of prose, comments,
/// blanks and settings, values on one line and on several, comments after values, CRLF or LF,
/// with and without a last newline, a byte order mark, and a `[t]` table at the end, with a
/// default text that comments out some of the settings. Taking out each setting gives the text
/// with the lines of that setting cut out, and the commented line of the default text in their
/// place where the file has none of its own. It reads as the old file without that one setting,
/// and taking out a setting the file never held changes nothing.
#[test]
fn an_unset_of_any_setting_cuts_its_lines_and_nothing_else() {
    let file = std::path::Path::new("server.toml");
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let values = [
        "4",
        "\"a # not a comment\"",
        "true",
        "[1, 2]",
        "{ a = 1, b = \"x\" }",
        "[{nl}\t\"1.1.1.1\", # one{nl}\t\"9.9.9.9\",{nl}]",
        "\"\"\"{nl}two{nl}lines\"\"\"",
        "2026-10-21T08:00:00Z",
    ];
    // A setting: its key path, the byte range of its lines, and whether the default text
    // comments it out where the file does not.
    struct Setting {
        path: Vec<String>,
        range: std::ops::Range<usize>,
        put_back: Option<Vec<String>>,
    }
    for _ in 0..800 {
        let nl = if next(2) == 0 { "\n" } else { "\r\n" };
        let mut text = String::new();
        if next(5) == 0 {
            text.push('\u{feff}');
        }
        let (mut documented, mut documented_table) = (String::from("#: prose\n"), String::new());
        let mut settings: Vec<Setting> = Vec::new();
        let table = next(3) == 0;
        for part in [None, Some("t")].into_iter().take(1 + usize::from(table)) {
            if let Some(name) = part {
                text.push_str(&format!("{nl}[{name}]{nl}"));
            }
            for line in 0..next(8) + 1 {
                match next(4) {
                    0 => text.push_str(&format!("# note {line}{nl}")),
                    1 => text.push_str(&format!("#: prose {line}{nl}")),
                    2 => text.push_str(nl),
                    _ => {
                        let key = format!("{}{line}", part.unwrap_or("k"));
                        let own = next(4) == 0;
                        if own {
                            text.push_str(&format!("# {key} = 9{nl}"));
                        }
                        let commented = next(2) == 0;
                        // One line, or a list over three.
                        let block = match next(2) {
                            0 => vec![format!("# {key} = 0")],
                            _ => vec![
                                format!("# {key} = ["),
                                String::from("#\t1,"),
                                String::from("# ]"),
                            ],
                        };
                        if commented {
                            let into = if part.is_some() {
                                &mut documented_table
                            } else {
                                &mut documented
                            };
                            into.push_str(&format!("#: why\n{}\n", block.join("\n")));
                        }
                        let start = text.len();
                        let value = values[next(values.len() as u64) as usize].replace("{nl}", nl);
                        let indent = if next(3) == 0 { "  " } else { "" };
                        let after = if next(2) == 0 { " # why" } else { "" };
                        text.push_str(&format!("{indent}{key} = {value}{after}{nl}"));
                        let path = part.map(String::from).into_iter().chain([key]).collect();
                        settings.push(Setting {
                            path,
                            range: start..text.len(),
                            put_back: (commented && !own).then_some(block),
                        });
                    }
                }
            }
        }
        if next(2) == 0
            && let Some(last) = settings.last_mut()
            && last.range.end == text.len()
        {
            // No last newline after the last setting: the cut keeps the line end before it.
            text.truncate(text.len() - nl.len());
            last.range.end = text.len();
        }
        let documented = format!("{documented}\n# [t]\n\n{documented_table}");
        let before: toml::Table = toml::from_str(&text).unwrap();
        for setting in &settings {
            let name = setting.path.join(".");
            let line_end = if setting.range.end == text.len() && !text.ends_with('\n') {
                ""
            } else {
                nl
            };
            let between = match (line_end, text.contains("\r\n")) {
                ("", true) => "\r\n",
                ("", false) => "\n",
                (end, _) => end,
            };
            let back = setting
                .put_back
                .as_ref()
                .map(|block| format!("{}{line_end}", block.join(between)))
                .unwrap_or_default();
            let expected = format!(
                "{}{back}{}",
                &text[..setting.range.start],
                &text[setting.range.end..]
            );
            let after = unset_in_text(file, &text, &name, Some(&documented)).unwrap();
            assert_eq!(after, expected, "{name} of {text:?}");
            let mut left = before.clone();
            match setting.path.as_slice() {
                [key] => left.remove(key),
                [table, key] => left[table].as_table_mut().unwrap().remove(key),
                _ => unreachable!(),
            };
            assert_eq!(
                toml::from_str::<toml::Table>(&after).unwrap(),
                left,
                "{text:?}"
            );
        }
        for absent in ["never_held", "t.never_held", "never.held"] {
            assert_eq!(
                unset_in_text(file, &text, absent, Some(&documented)).unwrap(),
                text
            );
        }
    }
}

/// A dotted setting writes the table it names and no empty header above it.
/// A key may hold a dot, and the path is parsed the way TOML parses one. No file
/// today needs that, and `clients.toml` and the zone files will.
#[test]
fn a_dotted_setting_writes_one_table() {
    let after = set_in_text(
        std::path::Path::new("clients.toml"),
        "",
        "group.\"the.kids\".block",
        "\"strict\"",
    )
    .unwrap();

    assert_eq!(after, "[group.\"the.kids\"]\nblock = \"strict\"\n");
    let document: toml_edit::DocumentMut = after.parse().unwrap();
    assert_eq!(
        document["group"]["the.kids"]["block"].as_str(),
        Some("strict"),
        "{after}"
    );
}

/// A key of a table that the file documents and leaves commented brings the commented header
/// and the commented line of the key to life in place. The banner stays the first line, the
/// table stands where the file documents it, and the other settings stay at the top level. A
/// table added by the document edit landed above the banner of a file of comments, and every
/// setting after it fell under the table. Review found it.
#[test]
fn a_key_of_a_commented_table_is_written_in_place() {
    let documented = concat!(
        "#: banner\n",
        "\n",
        "# max_retries = 2\n",
        "\n",
        "# [zones]\n",
        "\n",
        "#: prose\n",
        "# default_ttl = 3600\n",
        "# retry = 900\n",
    );
    let path = std::path::Path::new("server.toml");
    let after = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
    assert_eq!(
        after,
        documented
            .replace("# [zones]", "[zones]")
            .replace("# default_ttl = 3600", "default_ttl = 600")
    );
    let later = set_in_text(path, &after, "max_retries", "4").unwrap();
    let document: toml_edit::DocumentMut = later.parse().unwrap();
    assert_eq!(document["max_retries"].as_integer(), Some(4), "{later}");
    assert_eq!(
        document["zones"]["default_ttl"].as_integer(),
        Some(600),
        "{later}"
    );
    assert!(later.starts_with("#: banner\n"), "{later}");
    let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
    let document: toml_edit::DocumentMut = another.parse().unwrap();
    assert_eq!(
        document["zones"]["retry"].as_integer(),
        Some(60),
        "{another}"
    );
}

/// Two keys of a commented table in a row, on a file written with CRLF: the first brings the
/// header and its line to life, and the second brings its own commented line to life under
/// the table that is live now. No commented default stays beside its key, and every line keeps
/// its CRLF. The second key went through the edit of the document, which left `# retry = 900`
/// and wrote a bare LF. Review found it.
#[test]
fn two_keys_of_a_commented_table_keep_the_file_as_it_was() {
    let documented = "#: banner\r\n# [zones]\r\n# default_ttl = 3600\r\n# retry = 900\r\n";
    let path = std::path::Path::new("server.toml");
    let first = set_in_text(path, documented, "zones.default_ttl", "600").unwrap();
    let second = set_in_text(path, &first, "zones.retry", "60").unwrap();
    assert_eq!(
        second,
        "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\nretry = 60\r\n"
    );
    assert!(!second.replace("\r\n", "").contains('\n'), "{second:?}");
}

/// A key of `[zones]` on the file as it ships brings the commented `# [zones]` and the commented
/// line of the key to life in place. The banner stays the first line, the table stands where
/// the file documents it, the file reads with the value, and a later change of another setting
/// still reads. A table added by the document edit landed above the banner, and every setting
/// after it fell under the table. Review found it.
#[test]
fn a_key_of_zones_is_written_in_place_in_the_shipped_file() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let after = set_in_text(path, shipped, "zones.default_ttl", "600").unwrap();

    let before: Vec<&str> = shipped.lines().collect();
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(lines.len(), before.len());
    assert_eq!(lines[0], before[0], "the banner moved");
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    assert_eq!(lines[header], "[zones]");
    let key = lines
        .iter()
        .position(|line| line.starts_with("default_ttl"))
        .expect("the key is written");
    assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    assert_eq!(read(&after).zone_defaults().default_ttl(), 600);
    let later = set_in_text(path, &after, "store_names", "false").unwrap();
    let server = read(&later);
    assert!(!server.store_names());
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    let another = set_in_text(path, &later, "zones.retry", "60").unwrap();
    assert_eq!(read(&another).zone_defaults().soa_times()[2], 60);
}

/// A key of `[zones]` that the file as it ships documents in prose alone, with no commented
/// line, because it has no default: `ns_ttl` and `name_server`. The commented `# [zones]`
/// comes to life in place, and the key goes under the paragraph that names it, set apart by a
/// blank line. The banner stays first, the file grows by those two lines alone, and it reads
/// with the value. A key of the live table after it still lands. The change was refused before,
/// because no commented `# ns_ttl =` line stood under the header. Review found it.
#[test]
fn a_key_documented_in_prose_alone_is_written_under_its_paragraph() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let before: Vec<&str> = shipped.lines().collect();
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    for (key, value, named) in [
        ("ns_ttl", "86400", "such as ns_ttl = 86400"),
        (
            "name_server",
            "\"ns1.example.net\"",
            "such as name_server = \"ns1.example.net\"",
        ),
    ] {
        let after = set_in_text(path, shipped, &format!("zones.{key}"), value).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len() + 2, "{key}:\n{after}");
        assert_eq!(lines[0], before[0], "{key}: the banner moved");
        assert_eq!(lines[header], "[zones]", "{key}");
        let paragraph = before
            .iter()
            .position(|line| line.starts_with("#:") && line.contains(named))
            .expect("the paragraph that names the key");
        let end = (paragraph..before.len())
            .find(|at| !before[*at].starts_with("#:"))
            .unwrap();
        // The paragraph, its blank line, the key, and a new blank line before the next.
        assert_eq!(before[end], "", "{key}");
        assert_eq!(lines[end], "", "{key}");
        assert_eq!(lines[end + 1], format!("{key} = {value}"), "{key}");
        assert_eq!(lines[end + 2], "", "{key}");
        assert_eq!(lines[end + 3], before[end + 1], "{key}");
        let server = read(&after);
        match key {
            "ns_ttl" => assert_eq!(server.zone_defaults().ns_ttl(), Some(86400)),
            _ => assert_eq!(
                server
                    .zone_defaults()
                    .name_server()
                    .map(ToString::to_string),
                Some(String::from("ns1.example.net."))
            ),
        }
        let later = set_in_text(path, &after, "zones.default_ttl", "600").unwrap();
        assert_eq!(read(&later).zone_defaults().default_ttl(), 600, "{key}");
    }
    // One paragraph that names the key on two of its lines is one paragraph, and the key goes
    // after it. A key with a sign of a key before it, as `old-ns_ttl = 60`, names another key.
    let twice = "#: banner\n\n# [zones]\n\n#: Use ns_ttl = 60 for a test,\n\
                 #: or ns_ttl = 86400 to keep.\n\n#: The next.\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, twice, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\n\n#: Use ns_ttl = 60 for a test,\n#: or ns_ttl = 86400 to \
         keep.\n\nns_ttl = 60\n\n#: The next.\n\n# retry = 900\n"
    );
    let other = "#: banner\n\n# [zones]\n\n#: Such as old-ns_ttl = 60.\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, other, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\nns_ttl = 60\n\n#: Such as old-ns_ttl = 60.\n\n\
         # retry = 900\n"
    );
    // A key that no paragraph names goes right under the header that comes to life.
    let bare = "#: banner\n\n# [zones]\n\n#: prose\n\n# retry = 900\n";
    assert_eq!(
        set_in_text(path, bare, "zones.ns_ttl", "60").unwrap(),
        "#: banner\n\n[zones]\nns_ttl = 60\n\n#: prose\n\n# retry = 900\n"
    );
}

/// A setting at the top of the file that the file as it ships documents in prose alone, with no
/// commented line, because it has no default of its own: `forwarder_timeout_ms` and
/// `forwarder_retries`. A first change writes the key right under the paragraph that names it.
/// The banner stays the first line, the file grows by that line alone, it reads with the value,
/// and a later change of another setting keeps it. A `null` of it gives back the file as it shipped. The document edit wrote
/// the key above the banner. Where no one paragraph names the setting, the document
/// edit still writes it, and the file reads.
#[test]
fn a_setting_documented_in_prose_alone_is_written_under_its_paragraph() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let before: Vec<&str> = shipped.lines().collect();
    for (key, value) in [("forwarder_timeout_ms", "500"), ("forwarder_retries", "1")] {
        let after = set_in_text(path, shipped, key, value).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), before.len() + 1, "{key}:\n{after}");
        assert_eq!(lines[0], before[0], "{key}: the banner moved");
        let named = format!("{key} = {value}");
        let paragraph = before
            .iter()
            .position(|line| line.starts_with("#:") && line.contains(&named))
            .expect("the paragraph that names the key with this example");
        let end = (paragraph..before.len())
            .find(|at| !before[*at].starts_with("#:"))
            .unwrap();
        // The paragraph, the key right under it, and the blank line of the paragraph.
        assert_eq!(before[end], "", "{key}");
        assert_eq!(lines[..end], before[..end], "{key}");
        assert_eq!(lines[end], named, "{key}");
        assert_eq!(lines[end + 1..], before[end..], "{key}");
        // A `null` then gives the file back as it shipped.
        let unset = Edit::Unset {
            path: Path::new("server.toml"),
            setting: key,
        };
        assert_eq!(edit_text(path, &after, &unset).unwrap(), shipped, "{key}");
        let later = set_in_text(path, &after, "store_names", "false").unwrap();
        assert_eq!(
            read(&later),
            read(&format!("{key} = {value}\nstore_names = false\n")),
            "{key}"
        );
    }
    // A file written with CRLF stays that way.
    let crlf = "#: banner\r\n\r\n#: as forwarder_retries = 1\r\n\r\n# max_retries = 2\r\n";
    assert_eq!(
        set_in_text(path, crlf, "forwarder_retries", "3").unwrap(),
        "#: banner\r\n\r\n#: as forwarder_retries = 1\r\nforwarder_retries = 3\r\n\r\n\
         # max_retries = 2\r\n"
    );
    // A paragraph that ends the file with no line end: the document edit, so a `null` after the
    // change gives back the same bytes.
    let unterminated = "#: forwarder_retries = 1";
    let written = set_in_text(path, unterminated, "forwarder_retries", "3").unwrap();
    assert_eq!(written, "forwarder_retries = 3\n#: forwarder_retries = 1");
    let unset = Edit::Unset {
        path: Path::new("server.toml"),
        setting: "forwarder_retries",
    };
    assert_eq!(edit_text(path, &written, &unset).unwrap(), unterminated);
    // Two paragraphs that name it, or none: the document edit, and the file reads.
    for text in [
        "#: banner\n\n#: as forwarder_retries = 1\n\n#: or forwarder_retries = 2\n",
        "#: banner\n\n#: prose\n\n# max_retries = 2\n",
    ] {
        let written = set_in_text(path, text, "forwarder_retries", "3").unwrap();
        assert_eq!(
            written,
            format!("forwarder_retries = 3\n{text}"),
            "{text:?}"
        );
        assert_eq!(read(&written).forwarder_retries(), 3);
    }
}

/// A list of rules of transfers in the file as it ships writes `[[zones.transfer.allow]]` at
/// the end, so `zones` is a table with no header of its own. A key of `[zones]` after it brings
/// the commented `# [zones]` and the line of the key to life in place, as in the file with no
/// list. The edit of the document wrote `[zones]` above the banner. The files with no usable
/// commented header are in the next test.
#[test]
fn a_key_of_zones_after_the_rules_of_transfers_is_written_in_place() {
    let shipped = crate::ConfigFile::Server.default_text();
    let path = std::path::Path::new("server.toml");
    let set = |text: &str, setting: &str, value: &str| {
        let edit = Edit::Set {
            path: Path::new("server.toml"),
            setting,
            value,
        };
        edit_text(path, text, &edit).unwrap()
    };
    let rules = set(
        shipped,
        "zones.transfer.allow",
        r#"[{ from = ["192.0.2.53"] }]"#,
    );
    assert!(
        rules.starts_with(shipped),
        "the rules go at the end: {rules}"
    );
    let after = set(&rules, "zones.default_ttl", "600");

    let before: Vec<&str> = rules.lines().collect();
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(lines.len(), before.len(), "{after}");
    let header = before
        .iter()
        .position(|line| *line == "# [zones]")
        .expect("the file documents the table");
    assert_eq!(
        lines[..header],
        before[..header],
        "the text above the table moved"
    );
    assert_eq!(lines[header], "[zones]");
    let key = lines
        .iter()
        .position(|line| line.starts_with("default_ttl"))
        .expect("the key is written");
    assert!(key > header && lines[key] == "default_ttl = 600", "{after}");

    let read = |text: &str| {
        let raw: crate::raw::Server = toml::from_str(text).unwrap();
        crate::Server::validate(raw, path).unwrap()
    };
    let networks = |server: &crate::Server| -> Vec<Vec<String>> {
        let rules = server.zone_defaults().transfer().rules();
        rules
            .iter()
            .map(|rule| rule.networks().iter().map(ToString::to_string).collect())
            .collect()
    };
    let server = read(&after);
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
    let another = set(&after, "zones.retry", "60");
    let server = read(&another);
    assert_eq!(server.zone_defaults().soa_times()[2], 60);
    assert_eq!(server.zone_defaults().default_ttl(), 600);
    assert_eq!(networks(&server), [vec!["192.0.2.53"]]);
    assert!(another.starts_with(&shipped[..shipped.find("# [zones]").unwrap()]));
}

/// Where `zones` stands only in the headers of its blocks, a key of `[zones]` keeps the order
/// of the text. With no commented `# [zones]`, the header and the key go right above the first
/// block, below a banner or any other text. A commented header with a comment after it comes to
/// life with its comment. The edit of the document wrote `[zones]` above the banner in both.
/// Breaks: no header above the blocks, and a commented header matched only without a comment.
#[test]
fn a_key_of_zones_beside_its_blocks_keeps_the_order_of_the_text() {
    let path = std::path::Path::new("server.toml");
    let blocks = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    for (before, after) in [
        (
            format!("#: server banner\n{blocks}"),
            format!("#: server banner\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("max_retries = 4\n\n# the rack\n{blocks}"),
            format!("max_retries = 4\n\n# the rack\n[zones]\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("#: banner\n\n# [zones] # defaults\n\n# default_ttl = 3600\n\n{blocks}"),
            format!("#: banner\n\n[zones] # defaults\n\ndefault_ttl = 600\n\n{blocks}"),
        ),
        (
            format!("#: banner\r\n{}", blocks.replace('\n', "\r\n")),
            format!(
                "#: banner\r\n[zones]\r\ndefault_ttl = 600\r\n\r\n{}",
                blocks.replace('\n', "\r\n")
            ),
        ),
    ] {
        let written = set_in_text(path, &before, "zones.default_ttl", "600").unwrap();
        assert_eq!(written, after, "{before:?}");
        let raw: crate::raw::Server = toml::from_str(&written).unwrap();
        let server = crate::Server::validate(raw, path).unwrap();
        assert_eq!(server.zone_defaults().default_ttl(), 600);
        assert_eq!(server.zone_defaults().transfer().rules().len(), 1);
    }
}

/// A key of a table that the file neither holds nor documents is refused, and so is one whose
/// commented header would take a setting written below it into the table.
#[test]
fn a_key_of_a_table_with_nowhere_to_go_is_refused() {
    let path = std::path::Path::new("server.toml");
    let why = set_in_text(path, "#: prose\n\n# max_retries = 2\n", "zones.retry", "60")
        .unwrap_err()
        .to_string();
    assert!(why.contains("no commented `# [zones]`"), "{why}");
    let taken = "#: prose\n# [zones]\n# retry = 900\nmax_retries = 4\n";
    let why = set_in_text(path, taken, "zones.retry", "60")
        .unwrap_err()
        .to_string();
    assert!(why.contains("zones.retry"), "{why}");
}

/// A setting the file documents and leaves commented is brought to life where
/// it is documented, rather than added above the file's own banner.
#[test]
fn a_first_change_replaces_the_commented_default() {
    let text = concat!(
        "#: server.toml - how this server resolves.\n",
        "\n",
        "#: How many times to ask again.\n",
        "\n",
        "# max_retries = 2\n",
    );
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();

    assert_eq!(
        after,
        concat!(
            "#: server.toml - how this server resolves.\n",
            "\n",
            "#: How many times to ask again.\n",
            "\n",
            "max_retries = 4\n",
        )
    );
}

/// A setting that is already written is edited in place, and the commented
/// line somewhere else in the file is left alone. Two candidates make the
/// choice a guess, so the document edit takes it.
#[test]
fn a_setting_that_is_written_is_not_looked_for_in_the_comments() {
    let text = "# max_retries = 2\nmax_retries = 3\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();
    assert_eq!(after, "# max_retries = 2\nmax_retries = 4\n");

    let twice = "# max_retries = 2\n# max_retries = 5\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        twice,
        "max_retries",
        "4",
    )
    .unwrap();
    assert!(after.contains("max_retries = 4"), "{after}");
    assert!(after.contains("# max_retries = 2"), "{after}");
}

/// A commented setting under a table header documents that table's setting,
/// not the one being changed, so it is left alone.
#[test]
fn a_commented_line_inside_a_table_is_not_the_one_to_uncomment() {
    let text = "[somewhere]\n# max_retries = 2\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .unwrap();

    assert!(after.contains("# max_retries = 2"), "{after}");
    let document: toml_edit::DocumentMut = after.parse().unwrap();
    assert!(document.get("max_retries").is_some(), "{after}");
}

/// A value that carries a line break is refused rather than cut down to its first line.
///
/// Uncommenting builds text rather than editing a document, so whatever follows the break
/// used to land on its own line: a second setting, or a table header and a table under it.
/// Both are legal TOML, so the file validated and the change landed while the audit row
/// named one setting. Reading the first value alone was the other outcome, and it accepted
/// a payload asking for two changes. Found by review.
#[test]
fn a_value_that_is_more_than_one_value_is_refused() {
    let text = "# max_retries = 2\n# cache_bytes = 67108864\n";
    for value in [
        "4\nmax_udp_payload = 512",
        "4\n[somewhere]\nkey = 1",
        "4 # a note\ncache_bytes = 1",
    ] {
        let refused = set_in_text(
            std::path::Path::new("server.toml"),
            text,
            "max_retries",
            value,
        )
        .expect_err("that is two settings");
        assert!(
            refused.to_string().contains("more than one value"),
            "{refused}"
        );
    }

    // The writing is held to the same promise, on its own. The value check above is what
    // refuses these payloads today, so this calls the check the write goes through
    // rather than reaching it through a payload. Review asked for that.
    let before: toml_edit::DocumentMut = "max_retries = 3\n".parse().expect("legal TOML");
    for after in [
        "max_retries = 4\nmax_udp_payload = 512\n",
        "max_retries = 4\n[somewhere]\nkey = 1\n",
    ] {
        let after: toml_edit::DocumentMut = after.parse().expect("legal TOML");
        assert!(
            !only_this_setting_arrived(&before, &after, "max_retries"),
            "a second key arrived with the one that was asked for"
        );
    }
    let after: toml_edit::DocumentMut = "max_retries = 3\ncache_bytes = 1\n"
        .parse()
        .expect("legal TOML");
    assert!(only_this_setting_arrived(&before, &after, "cache_bytes"));

    // And one value still lands, whichever way it is spelled. A multi-line array holds
    // its line breaks inside one value, so it is not what the refusal is about.
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        "# forwarders = [\"1.1.1.1\"]\n",
        "forwarders",
        "[\n  \"1.1.1.1\",\n  \"9.9.9.9\",\n]",
    )
    .expect("one value, written over several lines");
    let document: toml_edit::DocumentMut = after.parse().expect("legal TOML");
    assert_eq!(document.as_table().len(), 1, "{after}");
    assert!(after.contains("9.9.9.9"), "{after}");
}

/// A comment after a value belongs to the value, and an edit keeps it.
#[test]
fn an_inline_comment_survives_an_edit() {
    let text = "# above\nmax_retries = 3 # and why\nlatency_alpha = 20\n";
    let after = set_in_text(
        std::path::Path::new("server.toml"),
        text,
        "max_retries",
        "4",
    )
    .expect("4 is a number this file can hold");

    assert_eq!(
        after,
        "# above\nmax_retries = 4 # and why\nlatency_alpha = 20\n"
    );
}

/// Text this file cannot hold is refused with the setting named, and the file
/// is not touched.
#[test]
fn a_value_that_is_not_toml_is_refused_by_the_edit() {
    let error = set_in_text(
        std::path::Path::new("server.toml"),
        "max_retries = 3\n",
        "max_retries",
        "= = =",
    )
    .expect_err("that is not a value");
    assert_eq!(error.setting.as_deref(), Some("max_retries"), "{error}");
}
