//! The tables of a convert over the text of `zone.toml`: which keys go over and which go, for each
//! pair, each set of keys of the old file, and each written form of `update` and `transfer`, with
//! comment lines above, inside and after each. The applier's own tests are with the tests of the
//! journals, whose helpers they use.

use std::path::Path;
use tadoru_core::{Revision, UnixSeconds};

use super::*;

/// The generator of the cases: a linear congruential one, so a failing seed runs again.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % bound
    }

    fn chance(&mut self) -> bool {
        self.below(2) == 1
    }
}

/// What a line of a generated file is to the removal of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// A line of the key `key` of the file, which goes where that key goes.
    Of(&'static str),
    /// A comment line inside the item of the key, which goes with it.
    Inside(&'static str),
    /// A comment line that stays whatever goes: above, after or between items.
    Stays,
}

/// One generated `zone.toml`: its lines and the fate of each, in the order of the file.
#[derive(Debug, Default)]
struct File {
    /// The lines before the first header, with their fates.
    top: Vec<(String, Fate)>,
    /// The lines from the first header on.
    tables: Vec<(String, Fate)>,
    /// Each table that the file writes, with its form.
    forms: Vec<(&'static str, &'static str)>,
}

impl File {
    fn text(&self) -> String {
        self.top
            .iter()
            .chain(&self.tables)
            .map(|(line, _)| format!("{line}\n"))
            .collect()
    }

    /// The keys of the file in the order of their first line.
    fn keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        for (_, fate) in self.top.iter().chain(&self.tables) {
            if let Fate::Of(key) = fate
                && !keys.contains(key)
            {
                keys.push(*key);
            }
        }
        keys
    }
}

/// The written forms of a table of `zone.toml`.
const FORMS: [&str; 7] = [
    "table",
    "sub-tables",
    "array with its table line",
    "array alone",
    "dotted keys",
    "dotted keys split by a key that stays",
    "inline table",
];

/// Write the table `key`, `update` or `transfer`, in the form `form` into `file`, with a comment
/// line above it, one inside where the form has two lines or more, and one after it. `split` is
/// the line of a key that stays, which the split form puts between its dotted keys. The `top` part
/// comes before every header.
fn write_table(
    file: &mut File,
    key: &'static str,
    form: &'static str,
    split: &mut Vec<(String, Fate)>,
) {
    // The split form needs a key that stays between its dotted keys.
    let form = match form {
        "dotted keys split by a key that stays" if split.is_empty() => "dotted keys",
        form => form,
    };
    file.forms.push((key, form));
    let sub = if key == "update" { "aging" } else { "extra" };
    let above = (format!("# above {key}"), Fate::Stays);
    let after = (format!("# after {key}"), Fate::Stays);
    let inside = (format!("# inside {key}"), Fate::Inside(key));
    let of = |line: String| (line, Fate::Of(key));
    let lines: Vec<(String, Fate)> = match form {
        "table" => vec![
            above,
            of(format!("[{key}]")),
            inside,
            of(format!("{key}_a = 1")),
            after,
        ],
        "sub-tables" => vec![
            above,
            of(format!("[{key}]")),
            of(format!("{key}_a = 1")),
            inside,
            of(format!("[{key}.{sub}]")),
            of(format!("{key}_b = \"7d\"")),
            after,
        ],
        "array with its table line" => vec![
            above,
            of(format!("[{key}]")),
            of(format!("[[{key}.allow]]")),
            of(format!("from = [\"192.0.2.1\"] # {key} one")),
            inside,
            of(format!("[[{key}.allow]]")),
            of(format!("from = [\"192.0.2.2\"] # {key} two")),
            after,
        ],
        "array alone" => vec![
            above,
            of(format!("[[{key}.allow]]")),
            inside,
            of(format!("from = [\"192.0.2.1\"] # {key} one")),
            after,
        ],
        "dotted keys" => {
            file.top.extend([
                above,
                of(format!("{key}.allow = []")),
                inside,
                of(format!("{key}.{sub}.{key}_b = \"7d\"")),
                after,
            ]);
            return;
        }
        "dotted keys split by a key that stays" => {
            file.top.extend([above, of(format!("{key}.allow = []"))]);
            file.top
                .push((format!("# between {key} and a key"), Fate::Stays));
            file.top.append(split);
            file.top.extend([
                (format!("# between a key and {key}"), Fate::Stays),
                of(format!("{key}.{sub}.{key}_b = \"7d\"")),
                after,
            ]);
            return;
        }
        "inline table" => {
            file.top
                .extend([above, of(format!("{key} = {{ allow = [] }}")), after]);
            return;
        }
        _ => unreachable!("a form of FORMS"),
    };
    file.tables.extend(lines);
}

/// The keys that a zone of the kind `from` can hold, other than `name`, `kind`, `update`,
/// `transfer` and `primaries`, each with the line that writes it.
fn scalars(from: Source) -> Vec<(&'static str, &'static str)> {
    let query_from = (
        "query_from",
        "query_from = [\n  # the home network\n  \"192.168.0.0/16\",\n]",
    );
    let notify = ("notify", "notify = [\"192.0.2.53\"]");
    let notify_key = ("notify_key", "notify_key = \"notify.example\"");
    // The keys of a member of a catalog zone of this server, which a primary and a secondary take.
    let member = [
        ("catalog", "catalog = \"cat-test\""),
        ("catalog_groups", "catalog_groups = [\"red\", \"blue\"]"),
        ("catalog_leaving", "catalog_leaving = \"old-cat\""),
        ("catalog_epoch", "catalog_epoch = 3"),
    ];
    match from {
        Source::Primary => [
            ("enabled", "enabled = false"),
            ("default_ttl", "default_ttl = 600"),
            ("ns_ttl", "ns_ttl = 3600"),
            ("record_expiry", "record_expiry = true"),
            ("serial", "serial = \"date\""),
            query_from,
            notify,
            notify_key,
        ]
        .into_iter()
        .chain(member)
        .collect(),
        Source::StaticStub | Source::LearnedStub => vec![
            ("enabled", "enabled = false"),
            ("dnssec", "dnssec = \"insecure\""),
            ("rebind_protection", "rebind_protection = false"),
        ],
        Source::Secondary => vec![
            ("enabled", "enabled = false"),
            query_from,
            notify,
            notify_key,
            ("notify_from", "notify_from = [\"192.0.2.9\"]"),
            ("primary_key", "primary_key = \"xfr.example\""),
            ("min_refresh", "min_refresh = \"5m\""),
            ("max_refresh", "max_refresh = \"1d\""),
            ("min_retry", "min_retry = \"1m\""),
            ("max_retry", "max_retry = \"1h\""),
            ("zonemd", "zonemd = \"verify\""),
        ]
        .into_iter()
        .chain(member)
        .collect(),
    }
}

/// The word of `kind` of a zone that is `from`.
fn was_word(from: Source) -> &'static str {
    match from {
        Source::Primary => "primary",
        Source::StaticStub | Source::LearnedStub => "stub",
        Source::Secondary => "secondary",
    }
}

/// A random old `zone.toml` of the kind `from`, drawn from `random`.
fn drawn(random: &mut Random, from: Source) -> File {
    let mut file = File::default();
    let name = (String::from("name = \"example.test\""), Fate::Of("name"));
    let mut lines = vec![name];
    match from {
        Source::Primary if random.chance() => {}
        from => lines.push((format!("kind = \"{}\"", was_word(from)), Fate::Of("kind"))),
    }
    if matches!(from, Source::LearnedStub | Source::Secondary) {
        lines.push((
            String::from("primaries = [\"192.0.2.9\"]"),
            Fate::Of("primaries"),
        ));
    }
    for (key, line) in scalars(from) {
        if random.chance() {
            lines.push((format!("# about {key}"), Fate::Stays));
            for part in line.lines() {
                lines.push((part.to_string(), Fate::Of(key)));
            }
        }
    }
    // A primary holds `update` and `transfer` in any form, or not at all, and a secondary
    // `transfer`. The split form puts the lines of the keys that stay between its dotted keys.
    let tables: &[&'static str] = match from {
        Source::Primary => &["update", "transfer"],
        Source::Secondary => &["transfer"],
        Source::StaticStub | Source::LearnedStub => &[],
    };
    for key in tables {
        match random.below(FORMS.len() + 1) {
            0 => {}
            form => write_table(&mut file, key, FORMS[form - 1], &mut lines),
        }
    }
    let mut top = std::mem::take(&mut file.top);
    lines.append(&mut top);
    file.top = lines;
    file
}

/// The targets of a zone of the kind `from`, drawn from `random`: each kind or source that it
/// has a pair with.
fn target_of(random: &mut Random, from: Source) -> Target {
    let primaries = || vec![String::from("10.0.0.53"), String::from("10.0.0.54:5353")];
    let serial = match random.below(3) {
        0 => None,
        1 => Some(zone::SerialScheme::Increment),
        _ => Some(zone::SerialScheme::UnixTime),
    };
    let all = [
        Target::Primary { serial },
        Target::StaticStub,
        Target::LearnedStub {
            primaries: primaries(),
        },
        Target::Secondary {
            primaries: primaries(),
        },
    ];
    let pairs: Vec<Target> = all
        .into_iter()
        .filter(|target| {
            !matches!(
                (target, from),
                (Target::Primary { .. }, Source::Primary)
                    | (Target::StaticStub, Source::StaticStub)
                    | (Target::LearnedStub { .. }, Source::LearnedStub)
                    | (Target::Secondary { .. }, Source::Secondary)
            )
        })
        .collect();
    pairs[random.below(pairs.len())].clone()
}

/// The keys that go over, by the tables of the pairs of a convert, written again here: `enabled`
/// always; `dnssec` and `rebind_protection` between two stubs; `query_from`, `notify`,
/// `notify_key`, `transfer` and the four keys of a member of a catalog between a primary and a
/// secondary; `primaries`
/// between a learned stub and a secondary. No other key.
fn goes_over(from: Source, target: &Target, key: &str) -> bool {
    let pair = (from, target);
    match key {
        "enabled" => true,
        "dnssec" | "rebind_protection" => matches!(
            pair,
            (
                Source::StaticStub | Source::LearnedStub,
                Target::StaticStub | Target::LearnedStub { .. }
            )
        ),
        "query_from" | "notify" | "notify_key" | "transfer" | "catalog" | "catalog_groups"
        | "catalog_leaving" | "catalog_epoch" => matches!(
            pair,
            (Source::Primary, Target::Secondary { .. })
                | (Source::Secondary, Target::Primary { .. })
        ),
        "primaries" => matches!(
            pair,
            (Source::LearnedStub, Target::Secondary { .. })
                | (Source::Secondary, Target::LearnedStub { .. })
        ),
        _ => false,
    }
}

/// The primaries that `target` writes, where it names them.
fn primaries_of(target: &Target) -> Option<&Vec<String>> {
    match target {
        Target::LearnedStub { primaries } | Target::Secondary { primaries } => Some(primaries),
        Target::Primary { .. } | Target::StaticStub => None,
    }
}

/// Each pair, with a secondary too, each set of keys of the old file, and each written form of
/// `update` and `transfer` meet the tables: the new `zone.toml` holds `name`, `kind`, the keys of
/// the request and the keys that go over, and no other key; `carried` and `dropped` name the other
/// keys of the old file in its order; every line that stays is there in its order and byte for
/// byte; and no line of a dropped key, nor a comment line inside one, is left. `primaries` that
/// goes over keeps its place with the value of the request. The four keys of a member of a catalog
/// are drawn on a primary and a secondary: [`convert_source`] refuses a case exactly where a
/// secondary that holds one goes to a stub, and every other case goes on to the text. Breaks: a
/// comment line inside a table left (the rule of the comment lines turned off), `dnssec` dropped
/// between two stubs, `query_from` dropped from a primary to a secondary, `transfer` kept from a
/// secondary to a stub, `primaries` dropped from a learned stub to a secondary, `catalog_epoch`
/// dropped from a secondary to a primary (the keys of a member taken out of `goes_over`), the old
/// refusal of the keys of a member with a secondary back, and the refusal of a secondary made a
/// stub taken out.
#[test]
fn a_convert_holds_the_table_of_the_keys_for_each_pair_and_form() {
    let mut random = Random(0x5eed_c0de);
    let mut forms_seen = std::collections::BTreeSet::new();
    let mut pairs_seen = std::collections::BTreeSet::new();
    let froms = [
        Source::Primary,
        Source::StaticStub,
        Source::LearnedStub,
        Source::Secondary,
    ];
    let id = zone::ZoneId::new("example-test").unwrap();
    let (mut refused, mut members) = (0, 0);
    for case in 0..4_000 {
        let from = froms[case % 4];
        let file = drawn(&mut random, from);
        let target = target_of(&mut random, from);
        pairs_seen.insert((
            format!("{from:?}"),
            kind_word(&target),
            primaries_of(&target).is_some(),
        ));
        let text = file.text();
        let table: toml::Table = text
            .parse()
            .unwrap_or_else(|error| panic!("{text}\n{error}"));
        let to_stub = matches!(target, Target::StaticStub | Target::LearnedStub { .. });
        let member = MEMBER_KEYS.iter().any(|key| table.contains_key(*key));
        let judged = convert_source(&id, &table, to_stub);
        if from == Source::Secondary && to_stub && member {
            assert!(judged.is_err(), "case {case}: {judged:?}\n{text}");
            refused += 1;
            continue;
        }
        assert_eq!(judged, Ok(from), "case {case}:\n{text}");
        if member {
            members += 1;
        }
        let (written, lists) = converted_text(Path::new("zone.toml"), &text, &table, from, &target)
            .unwrap_or_else(|error| panic!("case {case}:\n{text}\n{error}"));
        let read: toml::Table = written.parse().unwrap();
        let mut expected: toml::Table = table
            .iter()
            .filter(|(key, _)| *key == "name" || goes_over(from, &target, key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        expected.insert("kind".into(), kind_word(&target).into());
        if let Target::Primary {
            serial: Some(serial),
        } = &target
        {
            expected.insert("serial".into(), serial_word(*serial).into());
        }
        if let Some(primaries) = primaries_of(&target) {
            let primaries = primaries.iter().map(|p| toml::Value::from(p.as_str()));
            expected.insert("primaries".into(), toml::Value::Array(primaries.collect()));
        }
        assert_eq!(read, expected, "case {case}:\n{text}\n---\n{written}");
        let keys: Vec<&str> = file
            .keys()
            .into_iter()
            .filter(|key| !matches!(*key, "name" | "kind"))
            .collect();
        let carried: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|key| goes_over(from, &target, key))
            .collect();
        let dropped: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|key| !goes_over(from, &target, key))
            .collect();
        assert_eq!(lists.carried, carried, "case {case}:\n{text}");
        assert_eq!(lists.dropped, dropped, "case {case}:\n{text}");
        // Every line that stays, in its order, and none that goes. A `primaries` that goes over
        // takes the value of the request, so its line changes and is not looked for. A table that
        // goes over in dotted keys split by another key is written again by the writer of a
        // setting, which puts its dotted keys together: each line that stays is there, and the
        // order is not looked at.
        let regrouped = file.forms.iter().any(|(key, form)| {
            *form == "dotted keys split by a key that stays" && goes_over(from, &target, key)
        });
        let out: Vec<&str> = written.lines().collect();
        let mut at = 0;
        for (line, fate) in file.top.iter().chain(&file.tables) {
            let stays = match fate {
                Fate::Stays => Some(true),
                Fate::Of("kind") => Some(was_word(from) == kind_word(&target)),
                Fate::Of("primaries") if goes_over(from, &target, "primaries") => None,
                Fate::Of(key) => Some(*key == "name" || goes_over(from, &target, key)),
                Fate::Inside(key) => Some(goes_over(from, &target, key)),
            };
            if regrouped {
                if let Some(stays) = stays {
                    assert_eq!(out.contains(&line.as_str()), stays, "case {case}: {line:?}");
                }
                continue;
            }
            match (stays, out[at..].iter().position(|seen| seen == line)) {
                (None, _) => {}
                (Some(true), Some(found)) => at += found + 1,
                (Some(true), None) => {
                    panic!("case {case}: {line:?} is gone\n{text}\n---\n{written}")
                }
                (Some(false), found) => assert!(
                    found.is_none() && !out[..at].contains(&line.as_str()),
                    "case {case}: {line:?} is left\n{text}\n---\n{written}"
                ),
            }
        }
        forms_seen.extend(file.forms.iter().copied());
    }
    for key in ["update", "transfer"] {
        for form in FORMS {
            assert!(forms_seen.contains(&(key, form)), "{key} as {form}");
        }
    }
    // Each of the 12 pairs: 4 kinds before, each with its 3 targets.
    assert_eq!(pairs_seen.len(), 12, "{pairs_seen:?}");
    assert!(
        refused > 0 && members > 0,
        "{refused} refused, {members} members"
    );
}

/// The keys of a member of a catalog zone of this server.
const MEMBER_KEYS: [&str; 4] = [
    "catalog",
    "catalog_groups",
    "catalog_leaving",
    "catalog_epoch",
];

/// The kind of a zone with no pair and a member of a secondary catalog take no convert, each with
/// its words, to a stub and to any other kind; every other kind reads to its source. Breaks: the
/// arm of an unknown word back to a primary, which reads a secondary catalog as a primary; the
/// check of `member_of` taken out.
#[test]
fn the_kind_of_a_zone_with_no_pair_takes_no_convert() {
    let id = zone::ZoneId::new("a-test").unwrap();
    let meta = |text: &str| -> toml::Table { text.parse().unwrap() };
    for (text, source) in [
        ("name = \"a.test\"", Source::Primary),
        ("name = \"a.test\"\nkind = \"primary\"", Source::Primary),
        ("name = \"a.test\"\nkind = \"stub\"", Source::StaticStub),
        (
            "name = \"a.test\"\nkind = \"stub\"\nprimaries = [\"10.0.0.53\"]",
            Source::LearnedStub,
        ),
        (
            "name = \"a.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]",
            Source::Secondary,
        ),
    ] {
        for to_stub in [false, true] {
            assert_eq!(
                convert_source(&id, &meta(text), to_stub),
                Ok(source),
                "{text}"
            );
        }
    }
    for (word, which) in [
        (
            "secondary_catalog",
            "a zone of the kind \"secondary_catalog\"",
        ),
        ("catalog", "a catalog zone"),
        ("local_root", "the local root"),
        ("nonsense", "a zone of the kind \"nonsense\""),
    ] {
        let text = format!("name = \"a.test\"\nkind = \"{word}\"");
        for to_stub in [false, true] {
            let NoPair(words) = convert_source(&id, &meta(&text), to_stub).unwrap_err();
            assert!(
                words.starts_with(&format!("zone a-test is {which}, ")),
                "{words}"
            );
        }
    }
    // A member of a secondary catalog, to each kind.
    let member = meta(
        "name = \"a.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
         member_of = \"cat-test\"",
    );
    for to_stub in [false, true] {
        let NoPair(words) = convert_source(&id, &member, to_stub).unwrap_err();
        assert!(
            words.contains("a member of the secondary catalog cat-test"),
            "{words}"
        );
    }
}

/// A member of a catalog zone that this server produces, by each of its four keys alone and with
/// `catalog`, converts between a primary and a secondary both ways: each reads to its source, and
/// the key goes over in `carried` with its line byte for byte. A secondary that holds one takes no
/// convert into a stub, naming the key. The control: a primary that holds them converts to a stub
/// and drops them, as before. Breaks: the keys of a member taken out of `goes_over`, so a key is
/// dropped; the old refusal of a convert into or out of a secondary back; the refusal of a
/// secondary made a stub taken out; and that refusal without its check of a secondary, which
/// refuses the primary to a stub.
#[test]
fn a_member_of_a_produced_catalog_converts_between_a_primary_and_a_secondary() {
    let id = zone::ZoneId::new("a-test").unwrap();
    let lines = [
        ("catalog", "catalog = \"cat-test\""),
        ("catalog_groups", "catalog_groups = [\"red\"]"),
        ("catalog_leaving", "catalog_leaving = \"old-cat\""),
        ("catalog_epoch", "catalog_epoch = 3"),
    ];
    let secondary = Target::Secondary {
        primaries: vec![String::from("10.0.0.53")],
    };
    let primary = Target::Primary { serial: None };
    let stubs = [
        Target::StaticStub,
        Target::LearnedStub {
            primaries: vec![String::from("10.0.0.53")],
        },
    ];
    for (key, line) in lines {
        let mut sets = vec![(vec![key], line.to_string())];
        if key != "catalog" {
            sets.push((
                vec!["catalog", key],
                format!("catalog = \"cat-test\"\n{line}"),
            ));
        }
        for (named, keys) in sets {
            let pairs = [
                (
                    format!("name = \"a.test\"\n{keys}\n"),
                    Source::Primary,
                    &secondary,
                ),
                (
                    format!(
                        "name = \"a.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
                         {keys}\n"
                    ),
                    Source::Secondary,
                    &primary,
                ),
            ];
            for (text, from, target) in pairs {
                let table: toml::Table = text.parse().unwrap();
                assert_eq!(convert_source(&id, &table, false), Ok(from), "{text}");
                let (written, lists) =
                    converted_text(Path::new("zone.toml"), &text, &table, from, target)
                        .unwrap_or_else(|error| panic!("{text}\n{error}"));
                for each in &named {
                    assert!(lists.carried.contains(&each.to_string()), "{lists:?}");
                    assert!(!lists.dropped.contains(&each.to_string()), "{lists:?}");
                }
                for kept in keys.lines() {
                    assert!(written.lines().any(|out| out == kept), "{kept}\n{written}");
                }
                if from == Source::Secondary {
                    let NoPair(words) = convert_source(&id, &table, true).unwrap_err();
                    assert!(words.contains(&format!("holds {}, ", named[0])), "{words}");
                    assert!(words.contains("a stub holds no such key"), "{words}");
                }
            }
            // The control: a primary to a stub, which drops the keys as before.
            let primary_text = format!("name = \"a.test\"\n{keys}\n");
            let table: toml::Table = primary_text.parse().unwrap();
            assert_eq!(convert_source(&id, &table, true), Ok(Source::Primary));
            for stub in &stubs {
                let (written, lists) = converted_text(
                    Path::new("zone.toml"),
                    &primary_text,
                    &table,
                    Source::Primary,
                    stub,
                )
                .unwrap();
                assert!(!written.contains("catalog"), "{written}");
                for each in &named {
                    assert!(lists.dropped.contains(&each.to_string()), "{lists:?}");
                }
            }
        }
    }
}

/// A secondary that forwards updates and becomes a primary drops `[update]` with its rules, so the
/// primary holds no key of a secondary, and its text reads as a primary. Break: `goes_over` keeps
/// `update` from a secondary to a primary.
#[test]
fn a_secondary_that_forwards_updates_drops_its_rules_as_a_primary() {
    let text = "name = \"a.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\n\
                [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"client.test\"]\n";
    let table: toml::Table = text.parse().unwrap();
    let (written, lists) = converted_text(
        Path::new("zone.toml"),
        text,
        &table,
        Source::Secondary,
        &Target::Primary { serial: None },
    )
    .unwrap();
    assert!(lists.dropped.contains(&String::from("update")), "{lists:?}");
    assert!(!written.contains("update"), "{written}");
    let raw: settings::raw::Zone = toml::from_str(&written).unwrap();
    settings::zones::validate_meta(&raw, Path::new("zone.toml")).expect("a primary that reads");
}

/// The removal of a table alone, in each form, gives the text with the lines of the item and the
/// comment lines inside it taken out, and every other line byte for byte: a comment above, a
/// comment after, one between dotted keys and a key that stays, a byte order mark, and CRLF line
/// ends. Break: the comment rule that keeps a line whose nearest neighbours both belong to the
/// item, which leaves `# inside`.
#[test]
fn the_removal_of_a_table_cuts_its_lines_alone() {
    for form in FORMS {
        for (bom, end) in [("", "\n"), ("\u{feff}", "\r\n")] {
            let mut file = File::default();
            let mut split = vec![(String::from("enabled = true"), Fate::Of("enabled"))];
            write_table(&mut file, "transfer", form, &mut split);
            let mut lines = vec![(String::from("name = \"example.test\""), Fate::Of("name"))];
            lines.append(&mut split);
            lines.append(&mut file.top);
            lines.push((String::from("[other]"), Fate::Of("other")));
            lines.push((String::from("x = 1"), Fate::Of("other")));
            let all: Vec<(String, Fate)> = lines.into_iter().chain(file.tables).collect();
            let joined = |keep: &dyn Fn(&Fate) -> bool| -> String {
                let body: String = all
                    .iter()
                    .filter(|(_, fate)| keep(fate))
                    .map(|(line, _)| format!("{line}{end}"))
                    .collect();
                format!("{bom}{body}")
            };
            let text = joined(&|_| true);
            let expected = joined(&|fate| !matches!(fate, Fate::Of("transfer") | Fate::Inside(_)));
            let changed = remove_item(Path::new("zone.toml"), &text, "transfer")
                .unwrap_or_else(|error| panic!("{form}: {error}\n{text}"));
            assert_eq!(changed, expected, "{form}:\n{text}");
            assert_eq!(
                remove_item(Path::new("zone.toml"), &expected, "transfer").unwrap(),
                expected,
                "{form}: a text without the table comes back as it is"
            );
        }
    }
}

/// The lists that a row keeps read back from the text of the changes, and the reader of the
/// changes reads that text as before. Break: the `[convert]` table written before the files, or
/// under another name.
#[test]
fn the_lists_read_back_beside_the_changes() {
    let lists = ConvertLists {
        carried: vec!["enabled".into()],
        dropped: vec!["update".into(), "notify".into()],
    };
    let changes = settings::changes::Changes {
        files: vec![settings::changes::FileChange {
            file: "zones/a-test/zone.toml".into(),
            change: settings::changes::Change::Replaced,
            settings: Some(vec!["kind".into()]),
            more_settings: 0,
        }],
        more: 0,
    };
    let text = format!(
        "{}\n{}",
        changes.to_text().unwrap(),
        lists_text(&lists).unwrap()
    );
    assert_eq!(
        settings::changes::Changes::from_text(&text).unwrap(),
        changes
    );
    let row = state::Recorded {
        id: crate::command::tests::id("convert-1"),
        revision: Some(Revision::new(2)),
        origin: tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        },
        summary: String::new(),
        state: tadoru_core::CommandState::Activated,
        problem: None,
        generation: None,
        received_at: UnixSeconds::new(1),
        finished_at: None,
        changes: Some(text),
    };
    assert_eq!(convert_lists(&row), Some(lists));
    let plain = state::Recorded {
        changes: Some(changes.to_text().unwrap()),
        ..row
    };
    assert_eq!(convert_lists(&plain), None);
}

/// The identity of a convert holds each part of the request, so two requests that differ in one
/// part are two commands under one key, and a secondary is not the learned stub of the same
/// primaries. Break: the new id or a primary left out of the hash, or one tag for both kinds.
#[test]
fn the_identity_of_a_convert_holds_each_part() {
    let zone = zone::ZoneId::new("a-test").unwrap();
    let base = ConvertZone {
        zone: zone.clone(),
        to: None,
        target: Target::LearnedStub {
            primaries: vec!["10.0.0.53".into()],
        },
        records: None,
        files: vec!["zones/a-test/zone.toml".into()],
    };
    let others = [
        ConvertZone {
            to: Some(zone::ZoneId::new("a-test-2").unwrap()),
            ..base.clone()
        },
        ConvertZone {
            target: Target::LearnedStub {
                primaries: vec!["10.0.0.54".into()],
            },
            ..base.clone()
        },
        ConvertZone {
            target: Target::LearnedStub { primaries: vec![] },
            ..base.clone()
        },
        ConvertZone {
            target: Target::StaticStub,
            records: Some(String::new()),
            ..base.clone()
        },
        ConvertZone {
            target: Target::Primary { serial: None },
            records: Some(String::new()),
            ..base.clone()
        },
        ConvertZone {
            target: Target::Primary {
                serial: Some(zone::SerialScheme::Date),
            },
            records: Some(String::new()),
            ..base.clone()
        },
        ConvertZone {
            files: vec![],
            ..base.clone()
        },
        ConvertZone {
            target: Target::Secondary {
                primaries: vec!["10.0.0.53".into()],
            },
            ..base.clone()
        },
    ];
    let id_of = |convert: &ConvertZone| {
        crate::command::command_id_for_key("api", "key", &Payload::ConvertZone(convert.clone()))
    };
    let mut seen = std::collections::BTreeSet::new();
    assert!(seen.insert(id_of(&base).to_string()));
    for other in &others {
        assert!(seen.insert(id_of(other).to_string()), "{other:?}");
    }
}

/// A primary made of a secondary names its `records.zone` among the files that it writes and
/// touches, though the request carries no records: the applier makes them from the copy. Each
/// reader of the files of a payload sees it, such as the files of a pass and the hand-edit rule.
/// A secondary names its `zone.toml` alone. Break: the files written by `records` alone.
#[test]
fn a_promotion_names_its_records_among_the_files_that_it_writes() {
    let promotion = ConvertZone {
        zone: zone::ZoneId::new("copy-test").unwrap(),
        to: None,
        target: Target::Primary { serial: None },
        records: None,
        files: vec!["zones/copy-test/zone.toml".into()],
    };
    let records = Path::new("zones/copy-test/records.zone");
    assert!(promotion.written().iter().any(|path| path == records));
    let mut touched = Vec::new();
    crate::command::touched_paths_of(&Payload::ConvertZone(promotion.clone()), &mut touched);
    assert!(touched.iter().any(|path| path == records), "{touched:?}");
    assert!(!promotion.deleted().iter().any(|path| path == records));
    let secondary = ConvertZone {
        target: Target::Secondary {
            primaries: vec!["192.0.2.53".into()],
        },
        ..promotion
    };
    assert_eq!(
        secondary.written(),
        vec![Path::new("zones/copy-test/zone.toml").to_path_buf()]
    );
}
