//! The writer of `[member]` and of the `[[group]]` profiles: the place of each block and of its
//! rules, the three forms of `transfer`, the layouts that it refuses, the read-back check, and a
//! property test over random files and lists.

use std::path::Path;

use super::*;

const FILE: &str = "/config/zones/catalog/zone.toml";

/// The head of the `zone.toml` of a secondary catalog zone.
const HEAD: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                    primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

fn set(text: &str, which: Which, value: &str) -> Result<String, ConfigError> {
    replace(Path::new(FILE), text, which, Some(value))
}

fn unset(text: &str, which: Which) -> Result<String, ConfigError> {
    replace(Path::new(FILE), text, which, None)
}

/// The checked catalog of `text`.
fn catalog(text: &str) -> crate::zones::SecondaryCatalog {
    let raw: crate::raw::Zone = toml::from_str(text).unwrap();
    match crate::zones::validate_meta(&raw, Path::new(FILE))
        .unwrap()
        .kind()
    {
        crate::zones::ZoneKind::SecondaryCatalog(catalog) => (**catalog).clone(),
        other => panic!("{other:?}"),
    }
}

/// The networks of the rules of the profile `at` of `text`, or `None` where it writes no
/// `transfer`.
fn rules_of(text: &str, at: usize) -> Option<Vec<String>> {
    let catalog = catalog(text);
    let profile = &catalog.groups()[at];
    profile.settings().transfer().map(|rules| {
        rules
            .rules()
            .iter()
            .flat_map(|rule| rule.networks().iter().map(ToString::to_string))
            .collect()
    })
}

/// The file of the task line: comments, two profiles with two rules each, and `[member]` after
/// them.
fn two_profiles() -> String {
    format!(
        "{HEAD}\n# the profile of operator x\n[[group]]\nname = \"x\"\nmin_refresh = 60\n\
         [[group.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n[[group.transfer.allow]]\n\
         from = [\"10.2.0.0/16\"]\n\n# the profile of operator y\n[[group]]\nname = \"y\"\n\
         [[group.transfer.allow]]\nfrom = [\"10.3.0.0/16\"]\n[[group.transfer.allow]]\n\
         from = [\"10.4.0.0/16\"]\n\n# the member table\n[member]\nmin_refresh = 900\n\
         [[member.transfer.allow]]\nfrom = [\"10.9.0.0/16\"]\n"
    )
}

/// The test of the task line: a `PATCH` that swaps the two profiles keeps each rule under its
/// profile, keeps each comment above a block by its place, keeps `[member]` and its rule, and reads
/// back as sent. Break: the rules of each block written after the last `[[group]]`.
#[test]
fn a_swap_of_two_profiles_keeps_each_rule_under_its_profile() {
    let text = two_profiles();
    let changed = set(
        &text,
        Which::Group,
        "[{ name = \"y\", transfer = { allow = [{ from = [\"10.3.0.0/16\"] }, { from = \
         [\"10.4.0.0/16\"] }] } }, { name = \"x\", min_refresh = 60, transfer = { allow = [{ \
         from = [\"10.1.0.0/16\"] }, { from = [\"10.2.0.0/16\"] }] } }]",
    )
    .unwrap();
    let names: Vec<String> = catalog(&changed)
        .groups()
        .iter()
        .map(|profile| profile.name().as_str().to_owned())
        .collect();
    assert_eq!(names, ["y", "x"], "{changed}");
    assert_eq!(
        rules_of(&changed, 0).unwrap(),
        ["10.3.0.0/16", "10.4.0.0/16"]
    );
    assert_eq!(
        rules_of(&changed, 1).unwrap(),
        ["10.1.0.0/16", "10.2.0.0/16"]
    );
    let x = changed.find("# the profile of operator x").unwrap();
    let y = changed.find("# the profile of operator y").unwrap();
    let first = changed.find("name = \"y\"").unwrap();
    let second = changed.find("name = \"x\"").unwrap();
    assert!(x < first && first < y && y < second, "{changed}");
    assert!(
        changed.contains("# the member table\n[member]\nmin_refresh = 900\n"),
        "{changed}"
    );
    let member = catalog(&changed).member().clone();
    assert_eq!(member.transfer().map(|rules| rules.rules().len()), Some(1));
}

/// The three forms of `transfer` under a profile and under `[member]`: absent writes no table, so
/// the member takes the rules of a later place, `{}` and `{ allow = [] }` write the header alone,
/// which closes the transfers, and rules write a block each. Break: `{}` written as no table.
#[test]
fn the_three_forms_of_transfer_read_back() {
    let groups = "[{ name = \"a\" }, { name = \"b\", transfer = {} }, { name = \"c\", transfer = \
                  { allow = [] } }, { name = \"d\", transfer = { allow = [{ from = \
                  [\"10.5.0.0/16\"] }] } }]";
    let changed = set(HEAD, Which::Group, groups).unwrap();
    assert_eq!(rules_of(&changed, 0), None, "{changed}");
    assert_eq!(rules_of(&changed, 1), Some(Vec::new()), "{changed}");
    assert_eq!(rules_of(&changed, 2), Some(Vec::new()), "{changed}");
    assert_eq!(rules_of(&changed, 3).unwrap(), ["10.5.0.0/16"], "{changed}");
    assert!(
        changed.contains("[[group]]\nname = \"b\"\n[group.transfer]\n"),
        "{changed}"
    );
    for (value, rules) in [
        ("{ min_refresh = 600 }", None),
        ("{ transfer = {} }", Some(0)),
        ("{ transfer = { allow = [] } }", Some(0)),
        (
            "{ transfer = { allow = [{ from = [\"10.6.0.0/16\"] }] } }",
            Some(1),
        ),
    ] {
        let changed = set(HEAD, Which::Member, value).unwrap();
        let member = catalog(&changed).member().clone();
        assert_eq!(
            member.transfer().map(|rules| rules.rules().len()),
            rules,
            "{changed}"
        );
    }
}

/// Layouts that the writer does not replace are refused with the words of a hand edit: `[member]`,
/// `[transfer]` or `[update]` between a `[[group]]` and its rules, and rules of `[member]` after a
/// `[[group]]`. Break: a span that runs to its last rule whatever stands in between.
#[test]
fn an_interleaved_table_is_refused() {
    let group = |between: &str| {
        format!(
            "{HEAD}[[group]]\nname = \"x\"\n{between}[[group.transfer.allow]]\nfrom = \
             [\"10.1.0.0/16\"]\n"
        )
    };
    let files = [
        group("[member]\nmin_refresh = 600\n"),
        group("[transfer]\n"),
        group("[update]\n"),
        format!(
            "{HEAD}[member]\nmin_refresh = 600\n[[group]]\nname = \"x\"\n\
             [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n"
        ),
    ];
    for text in files {
        toml::from_str::<toml::Table>(&text).expect("valid TOML");
        for (which, value) in [
            (Which::Group, "[{ name = \"z\" }]"),
            (Which::Member, "{ min_refresh = 60 }"),
        ] {
            let refused = set(&text, which, value).expect_err(&text);
            assert!(
                refused.to_string().contains("Send the whole file"),
                "{refused}"
            );
        }
    }
}

/// Two `[[group]]` headers in a row and then rules: TOML reads the rules under the second, and the
/// writer replaces both, the first with no transfer table. The control of the refusals above.
#[test]
fn two_profiles_in_a_row_then_rules_are_replaced() {
    let text = format!(
        "{HEAD}[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\n[[group.transfer.allow]]\n\
         from = [\"10.1.0.0/16\"]\n"
    );
    assert_eq!(rules_of(&text, 0), None);
    let changed = set(
        &text,
        Which::Group,
        "[{ name = \"a\" }, { name = \"b\", transfer = { allow = [{ from = [\"10.2.0.0/16\"] \
         }] } }]",
    )
    .unwrap();
    assert_eq!(rules_of(&changed, 0), None, "{changed}");
    assert_eq!(rules_of(&changed, 1).unwrap(), ["10.2.0.0/16"], "{changed}");
}

/// A `transfer` written inline or as dotted keys in a profile is a hand edit, and is refused.
#[test]
fn an_inline_or_dotted_transfer_is_refused() {
    for body in [
        "transfer = { allow = [{ from = [\"10.1.0.0/16\"] }] }\n",
        "transfer.allow = [{ from = [\"10.1.0.0/16\"] }]\n",
    ] {
        let text = format!("{HEAD}[[group]]\nname = \"x\"\n{body}");
        let refused = set(&text, Which::Group, "[{ name = \"z\" }]").expect_err(&text);
        assert!(
            refused.to_string().contains("Send the whole file"),
            "{refused}"
        );
    }
}

/// `member` sent as `null` takes the table and its rules out, and keeps the profiles. `group`
/// sent as `null` or `[]` takes every profile and its rules out, and keeps `[member]`.
#[test]
fn an_unset_takes_the_table_and_its_rules_out() {
    let text = two_profiles();
    let changed = unset(&text, Which::Member).unwrap();
    assert!(
        !changed.contains("[member]") && !changed.contains("member.transfer"),
        "{changed}"
    );
    assert_eq!(catalog(&changed).groups().len(), 2);
    for changed in [
        unset(&text, Which::Group).unwrap(),
        set(&text, Which::Group, "[]").unwrap(),
    ] {
        assert!(!changed.contains("[[group"), "{changed}");
        assert!(changed.contains("[[member.transfer.allow]]"), "{changed}");
        assert!(catalog(&changed).groups().is_empty());
    }
}

/// A list that checks to the one of the file keeps the file byte for byte, also where the spelling
/// differs, such as a primary with its port and `take = true`.
#[test]
fn a_list_equal_to_the_file_keeps_the_file() {
    let text = format!(
        "{HEAD}# a profile\n[[group]]\nname = \"x\"\nprimaries = [\"192.0.2.9\"]\n\
         [[group.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n"
    );
    let same = set(
        &text,
        Which::Group,
        "[{ name = \"x\", take = true, primaries = [\"192.0.2.9:53\"], transfer = { allow = [{ \
         from = [\"10.1.0.0/16\"] }] } }]",
    )
    .unwrap();
    assert_eq!(same, text);
    let member = format!("{HEAD}[member]\nmin_refresh = 900\n");
    assert_eq!(
        set(&member, Which::Member, "{ min_refresh = 900 }").unwrap(),
        member
    );
    assert_eq!(
        set(HEAD, Which::Member, "{}").unwrap(),
        HEAD,
        "no table and an empty one"
    );
}

/// `take` of `[member]`, `true` too, is refused at `member.take` before anything is written, so a
/// `[member]` that closes the transfers of every member stays closed. `take = true` of a profile is
/// still left out. Break: `take = true` left out of both tables, with no refusal.
#[test]
fn take_of_member_is_refused() {
    let closed = format!("{HEAD}[member]\n[member.transfer]\n");
    for value in [
        "{ take = true }",
        "{ take = false }",
        "{ take = true, min_refresh = 900 }",
    ] {
        let refused = set(&closed, Which::Member, value).unwrap_err();
        assert_eq!(
            refused.setting.as_deref(),
            Some("member.take"),
            "{value}: {refused}"
        );
    }
    let profile = set(HEAD, Which::Group, "[{ name = \"x\", take = true }]").unwrap();
    assert!(!profile.contains("take"), "{profile}");
    let skip = set(HEAD, Which::Group, "[{ name = \"x\", take = false }]").unwrap();
    assert!(skip.contains("take = false"), "{skip}");
}

/// An empty `[member]` sent back as `{}`, as a read gives it, keeps the file byte for byte, and an
/// `Unset` takes the same empty table out. Break: the check that keeps the file asked on an
/// `Unset` too.
#[test]
fn an_unset_takes_an_empty_member_out() {
    let empty = format!("{HEAD}# the member table\n[member]\n");
    assert_eq!(set(&empty, Which::Member, "{}").unwrap(), empty);
    let changed = unset(&empty, Which::Member).unwrap();
    assert!(!changed.contains("[member]"), "{changed}");
    assert!(changed.starts_with(HEAD), "{changed}");
    assert_eq!(
        unset(HEAD, Which::Member).unwrap(),
        HEAD,
        "no table to take out"
    );
}

/// A key that no table takes is refused at its place, before anything is written, and a
/// `transfer` of another shape too.
#[test]
fn a_key_of_no_table_is_refused_at_its_place() {
    let refused = set(
        HEAD,
        Which::Group,
        "[{ name = \"x\" }, { name = \"y\", colour = 1 }]",
    )
    .unwrap_err();
    assert_eq!(refused.setting.as_deref(), Some("group[1]"), "{refused}");
    let refused = set(HEAD, Which::Member, "{ transfer = { deny = [] } }").unwrap_err();
    assert_eq!(
        refused.setting.as_deref(),
        Some("member.transfer"),
        "{refused}"
    );
    let refused = set(HEAD, Which::Member, "[{ min_refresh = 1 }]").unwrap_err();
    assert_eq!(refused.setting.as_deref(), Some("member"), "{refused}");
}

/// The read-back check refuses a text that drops the rules of the table not sent, here the rules of
/// `[member]` in a change of the profiles, and one whose profiles do not read as sent. Break: the
/// check that compares the sent table alone.
#[test]
fn the_read_back_check_holds_the_table_not_sent() {
    let text = two_profiles();
    let file = Path::new(FILE);
    let entries = entries_of(file, Which::Group, Some("[{ name = \"x\" }]")).unwrap();
    let good = written(file, &text, Which::Group, Some(&entries)).unwrap();
    read_back(file, &text, &good, Which::Group, Some(&entries)).unwrap();
    let dropped = good.replace("[[member.transfer.allow]]\nfrom = [\"10.9.0.0/16\"]\n", "");
    assert_ne!(dropped, good);
    assert!(read_back(file, &text, &dropped, Which::Group, Some(&entries)).is_err());
    let other = good.replace("name = \"x\"", "name = \"w\"");
    assert!(read_back(file, &text, &other, Which::Group, Some(&entries)).is_err());
}

/// A generator of the property test, xorshift, so each seed gives one run.
struct Draw(u64);

impl Draw {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

/// One random profile, or `[member]` where `name` is `None`: its lines in the file, its rules as
/// blocks of the file, and the same table as an inline table. Its `transfer` is absent, empty or a
/// list of one or two rules.
fn draw_table(draw: &mut Draw, name: Option<&str>) -> (String, String, String) {
    let prefix = if name.is_some() { "group" } else { "member" };
    let mut file = String::new();
    let mut inline = Vec::new();
    if let Some(name) = name {
        inline.push(format!("name = \"{name}\""));
        file.push_str(&format!("name = \"{name}\"\n"));
    }
    if draw.next(2) == 0 {
        let bound = 60 + draw.next(1000);
        inline.push(format!("min_refresh = {bound}"));
        file.push_str(&format!("min_refresh = {bound}\n"));
    }
    let mut rules_text = String::new();
    match draw.next(3) {
        0 => {}
        1 => {
            inline.push(String::from("transfer = {}"));
            rules_text.push_str(&format!("[{prefix}.transfer]\n"));
        }
        _ => {
            let networks: Vec<String> = (0..=draw.next(2))
                .map(|_| format!("10.{}.0.0/16", draw.next(200)))
                .collect();
            for network in &networks {
                rules_text.push_str(&format!(
                    "[[{prefix}.transfer.allow]]\nfrom = [\"{network}\"]\n"
                ));
            }
            let rules: Vec<String> = networks
                .iter()
                .map(|network| format!("{{ from = [\"{network}\"] }}"))
                .collect();
            inline.push(format!("transfer = {{ allow = [{}] }}", rules.join(", ")));
        }
    }
    (file, rules_text, format!("{{ {} }}", inline.join(", ")))
}

/// Over random files, with 0 to 3 profiles, a `[member]` or none, comments, `[[transfer.allow]]` and other
/// keys, and random lists of profiles or `[member]` tables, each write reads back as sent, every
/// other value stays, and every comment line of the file outside the replaced tables stays.
#[test]
fn random_writes_read_back_and_keep_the_rest() {
    for seed in 1..=2_000u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut text = format!("{HEAD}max_members = {}\n# kept 0\n", 1 + draw.next(200));
        if draw.next(2) == 0 {
            text.push_str("\n# kept transfer\n[[transfer.allow]]\nfrom = [\"10.250.0.0/16\"]\n");
        }
        for at in 0..draw.next(4) {
            let (file, rules, _) = draw_table(&mut draw, Some(&format!("p{at}")));
            text.push_str(&format!("\n# profile {at}\n[[group]]\n{file}{rules}"));
        }
        if draw.next(2) == 0 {
            let (file, rules, _) = draw_table(&mut draw, None);
            text.push_str(&format!("\n# kept member\n[member]\n{file}{rules}"));
        }
        toml::from_str::<toml::Table>(&text).expect("the file reads");
        let comments: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("# kept"))
            .collect();
        let (which, value) = match draw.next(2) {
            0 => {
                let list: Vec<String> = (0..draw.next(4))
                    .map(|at| draw_table(&mut draw, Some(&format!("q{at}"))).2)
                    .collect();
                (Which::Group, format!("[{}]", list.join(", ")))
            }
            _ => (Which::Member, draw_table(&mut draw, None).2),
        };
        let changed = set(&text, which, &value)
            .unwrap_or_else(|error| panic!("seed {seed}: {error}\n{text}\n{value}"));
        let entries = entries_of(Path::new(FILE), which, Some(&value)).unwrap();
        if changed != text {
            read_back(Path::new(FILE), &text, &changed, which, Some(&entries))
                .unwrap_or_else(|error| panic!("seed {seed}: {error}"));
        }
        for comment in comments {
            assert!(
                changed.contains(comment),
                "seed {seed}: {comment}\n{changed}"
            );
        }
        assert_eq!(
            catalog(&changed).max_members(),
            catalog(&text).max_members(),
            "seed {seed}"
        );
    }
}

/// A file of LF line ends takes LF for a new table, where only a string of it holds CRLF. Break:
/// CRLF taken from any line.
#[test]
fn a_string_with_crlf_gives_no_crlf_to_a_new_table() {
    let text = format!("{HEAD}note = \"\"\"a\r\nb\"\"\"\n");
    assert_eq!(
        set(&text, Which::Member, "{ min_refresh = 900 }").unwrap(),
        format!("{text}\n[member]\nmin_refresh = 900\n")
    );
}
