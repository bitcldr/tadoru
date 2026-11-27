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
fn scalars(from: Before) -> Vec<(&'static str, &'static str)> {
    match from {
        Before::Primary => vec![
            ("enabled", "enabled = false"),
            ("default_ttl", "default_ttl = 600"),
            ("ns_ttl", "ns_ttl = 3600"),
            ("record_expiry", "record_expiry = true"),
            ("serial", "serial = \"date\""),
            (
                "query_from",
                "query_from = [\n  # the home network\n  \"192.168.0.0/16\",\n]",
            ),
            ("notify", "notify = [\"192.0.2.53\"]"),
        ],
        Before::StaticStub | Before::LearnedStub => vec![
            ("enabled", "enabled = false"),
            ("dnssec", "dnssec = \"insecure\""),
            ("rebind_protection", "rebind_protection = false"),
        ],
    }
}

/// A random old `zone.toml` of the kind `from`, drawn from `random`.
fn drawn(random: &mut Random, from: Before) -> File {
    let mut file = File::default();
    let name = (String::from("name = \"example.test\""), Fate::Of("name"));
    let mut lines = vec![name];
    match from {
        Before::Primary if random.chance() => {}
        Before::Primary => lines.push((String::from("kind = \"primary\""), Fate::Of("kind"))),
        Before::StaticStub | Before::LearnedStub => {
            lines.push((String::from("kind = \"stub\""), Fate::Of("kind")));
        }
    }
    if from == Before::LearnedStub {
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
    // A primary holds `update` and `transfer` in any form, or not at all. The split form puts the
    // lines of the keys that stay between its dotted keys.
    if from == Before::Primary {
        for key in ["update", "transfer"] {
            match random.below(FORMS.len() + 1) {
                0 => {}
                form => write_table(&mut file, key, FORMS[form - 1], &mut lines),
            }
        }
    }
    let mut top = std::mem::take(&mut file.top);
    lines.append(&mut top);
    file.top = lines;
    file
}

/// The targets of a zone of the kind `from`, drawn from `random`.
fn target_of(random: &mut Random, from: Before) -> Target {
    let learned = || Target::LearnedStub {
        primaries: vec![String::from("10.0.0.53"), String::from("10.0.0.54:5353")],
    };
    let serial = match random.below(3) {
        0 => None,
        1 => Some(zone::SerialScheme::Increment),
        _ => Some(zone::SerialScheme::UnixTime),
    };
    match (from, random.chance()) {
        (Before::Primary, true) => Target::StaticStub,
        (Before::Primary, false) => learned(),
        (Before::StaticStub, true) => Target::Primary { serial },
        (Before::StaticStub, false) => learned(),
        (Before::LearnedStub, true) => Target::Primary { serial },
        (Before::LearnedStub, false) => Target::StaticStub,
    }
}

/// The keys that go over, by the table of each pair.
fn goes_over(from: Before, target: &Target, key: &str) -> bool {
    let stubs = from != Before::Primary && !matches!(target, Target::Primary { .. });
    key == "enabled" || (stubs && matches!(key, "dnssec" | "rebind_protection"))
}

/// Each pair, each set of keys of the old file, and each written form of `update` and `transfer`
/// meet the tables: the new `zone.toml` holds `name`, `kind`, the keys of the request and the keys
/// that go over, and no other key; `carried` and `dropped` name the other keys of the old file in
/// its order; every line that stays is there in its order and byte for byte; and no line of a
/// dropped key, nor a comment line inside one, is left. Breaks: a comment line inside a table
/// left (the rule of the comment lines turned off), and `dnssec` dropped between two stubs.
#[test]
fn a_convert_holds_the_table_of_the_keys_for_each_pair_and_form() {
    let mut random = Random(0x5eed_c0de);
    let mut forms_seen = std::collections::BTreeSet::new();
    for case in 0..3_000 {
        let from = [Before::Primary, Before::StaticStub, Before::LearnedStub][case % 3];
        let file = drawn(&mut random, from);
        let target = target_of(&mut random, from);
        let text = file.text();
        let table: toml::Table = text
            .parse()
            .unwrap_or_else(|error| panic!("{text}\n{error}"));
        let (written, lists) = converted_text(Path::new("zone.toml"), &text, &table, from, &target)
            .unwrap_or_else(|error| panic!("case {case}:\n{text}\n{error}"));
        let read: toml::Table = written.parse().unwrap();
        let mut expected: toml::Table = table
            .iter()
            .filter(|(key, _)| *key == "name" || goes_over(from, &target, key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        match &target {
            Target::Primary { serial } => {
                if from != Before::Primary {
                    expected.insert("kind".into(), "primary".into());
                }
                if let Some(serial) = serial {
                    expected.insert("serial".into(), serial_word(*serial).into());
                }
            }
            Target::StaticStub | Target::LearnedStub { .. } => {
                expected.insert("kind".into(), "stub".into());
            }
        }
        if let Target::LearnedStub { primaries } = &target {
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
        // Every line that stays, in its order, and none that goes.
        let out: Vec<&str> = written.lines().collect();
        let mut at = 0;
        for (line, fate) in file.top.iter().chain(&file.tables) {
            let stubs = from != Before::Primary && !matches!(target, Target::Primary { .. });
            let stays = match fate {
                Fate::Stays => true,
                Fate::Of("kind") => stubs,
                Fate::Of(key) => *key == "name" || goes_over(from, &target, key),
                Fate::Inside(_) => false,
            };
            match (stays, out[at..].iter().position(|seen| seen == line)) {
                (true, Some(found)) => at += found + 1,
                (true, None) => panic!("case {case}: {line:?} is gone\n{text}\n---\n{written}"),
                (false, found) => assert!(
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
    let changes = crate::changes::Changes {
        files: vec![crate::changes::FileChange {
            file: "zones/a-test/zone.toml".into(),
            change: crate::changes::Change::Replaced,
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
    assert_eq!(crate::changes::Changes::from_text(&text).unwrap(), changes);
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
/// part are two commands under one key. Break: the new id or a primary left out of the hash.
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
