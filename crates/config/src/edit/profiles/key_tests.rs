//! A change of `[member]` or of `[[group]]` drops no key with no sign: a table sent whole that
//! leaves out a `primary_key`, a `notify_key` or a keyed `transfer` of the table of the file is
//! refused, unless it names the setting in `taken_out`, which the writer takes out. A profile is
//! matched by its `name`. The denial comes first in each test, each beside its control.

use std::path::Path;

use super::*;

const FILE: &str = "/config/zones/catalog/zone.toml";

/// The head of the `zone.toml` of a secondary catalog zone.
const HEAD: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                    primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

fn set(text: &str, which: Which, value: &str) -> Result<String, ConfigError> {
    replace(Path::new(FILE), text, which, Some(value))
}

/// The setting and the words of the refusal of `answer`.
fn refusal(answer: Result<String, ConfigError>) -> (Option<String>, String) {
    let refused = answer.expect_err("a refusal");
    (refused.setting.clone(), refused.to_string())
}

/// Each of the three settings that `[member]` holds, left out of the sent table, is refused at its
/// place, and the file stays. Sent with its value, the table is taken, and sent in `taken_out`, the
/// setting goes, and so does `taken_out`. A `transfer` whose keyed rule comes after a rule of
/// `from` alone is protected too. Breaks: no judge, a judge that reads the sent table in place of
/// the file, `taken_out` written into the file, and a `transfer` protected only where each of its
/// rules names a key.
#[test]
fn a_table_that_leaves_out_a_key_is_refused() {
    for (setting, line, value) in [
        (
            "primary_key",
            "primary_key = \"m.key\"\n",
            "primary_key = \"m.key\"",
        ),
        (
            "notify_key",
            "notify_key = \"n.key\"\n",
            "notify_key = \"n.key\"",
        ),
        (
            "transfer",
            "[[member.transfer.allow]]\nkey = [\"x.key\"]\n",
            "transfer = { allow = [{ key = [\"x.key\"] }] }",
        ),
    ] {
        let text = format!("{HEAD}[member]\nmin_refresh = 900\n{line}");
        let (at, words) = refusal(set(&text, Which::Member, "{ min_refresh = 600 }"));
        assert_eq!(
            at.as_deref(),
            Some(format!("member.{setting}").as_str()),
            "{words}"
        );
        assert!(words.contains("[member] holds"), "{words}");
        assert!(words.contains("send it as null"), "{words}");

        let kept = set(
            &text,
            Which::Member,
            &format!("{{ min_refresh = 600, {value} }}"),
        )
        .unwrap();
        assert!(kept.contains("min_refresh = 600"), "{kept}");
        assert!(
            kept.contains(line.trim_end().rsplit('\n').next().unwrap()),
            "{kept}"
        );

        let gone = set(
            &text,
            Which::Member,
            &format!("{{ min_refresh = 600, taken_out = [\"{setting}\"] }}"),
        )
        .unwrap();
        assert!(gone.contains("min_refresh = 600"), "{gone}");
        assert!(!gone.contains(TAKEN_OUT), "{gone}");
        assert!(!gone.contains("key"), "{gone}");
    }
    // A `transfer` whose first rule names no key and whose second names one is protected too.
    let text = format!(
        "{HEAD}[member]\n[[member.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n\
         [[member.transfer.allow]]\nkey = [\"x.key\"]\n"
    );
    let (at, words) = refusal(set(&text, Which::Member, "{ min_refresh = 600 }"));
    assert_eq!(at.as_deref(), Some("member.transfer"), "{words}");
    // A `transfer` of the file with no rule of a key is no protected setting.
    let text = format!("{HEAD}[member]\n[[member.transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n");
    set(&text, Which::Member, "{ min_refresh = 600 }").unwrap();
}

/// A profile is the profile of the file of the same name, wherever the list puts it. The file
/// holds `[a, b{key}]`, and the list `[b{key}, a]` is taken. The file holds `[a{key}, b]`, and the
/// list `[b, a]` is refused at the place of `a` in the list, with its name in the words. A profile
/// that the list leaves out goes, and a profile under a new name is a new profile. Break: a judge
/// that matches the profiles by their index.
#[test]
fn a_profile_is_matched_by_its_name() {
    let file = |a: &str, b: &str| {
        format!("{HEAD}[[group]]\nname = \"a\"\n{a}[[group]]\nname = \"b\"\n{b}")
    };
    let keyed = "primary_key = \"k.key\"\n";
    let text = file("", keyed);
    set(
        &text,
        Which::Group,
        "[{ name = \"b\", primary_key = \"k.key\" }, { name = \"a\" }]",
    )
    .unwrap();
    let text = file(keyed, "");
    let (at, words) = refusal(set(
        &text,
        Which::Group,
        "[{ name = \"b\" }, { name = \"a\" }]",
    ));
    assert_eq!(at.as_deref(), Some("group[1].primary_key"), "{words}");
    assert!(words.contains("profile \"a\""), "{words}");
    // A profile left out, and a profile under a new name: both meant.
    set(&text, Which::Group, "[{ name = \"b\" }]").unwrap();
    set(
        &text,
        Which::Group,
        "[{ name = \"renamed\" }, { name = \"b\" }]",
    )
    .unwrap();
    let (at, _) = refusal(set(
        &text,
        Which::Group,
        "[{ name = \"b\" }, { name = \"a\", taken_out = [\"notify_key\"] }]",
    ));
    assert_eq!(at.as_deref(), Some("group[1].primary_key"));
    let gone = set(
        &text,
        Which::Group,
        "[{ name = \"b\" }, { name = \"a\", taken_out = [\"primary_key\"] }]",
    )
    .unwrap();
    assert!(
        !gone.contains("k.key") && !gone.contains(TAKEN_OUT),
        "{gone}"
    );
}

/// `taken_out` takes a list of distinct settings of [`PROTECTED`] alone, none of which the table
/// sends with a value: each other shape is refused at its place. The control: a good list is
/// taken.
#[test]
fn taken_out_takes_the_protected_settings_alone() {
    let text = format!("{HEAD}[member]\nprimary_key = \"m.key\"\n");
    for value in [
        "{ taken_out = \"primary_key\" }",
        "{ taken_out = [1] }",
        "{ taken_out = [\"min_refresh\"] }",
        "{ taken_out = [\"primary_key\", \"primary_key\"] }",
        "{ primary_key = \"m.key\", taken_out = [\"primary_key\"] }",
    ] {
        let (at, words) = refusal(set(&text, Which::Member, value));
        assert_eq!(at.as_deref(), Some("member.taken_out"), "{value}: {words}");
    }
    set(
        &text,
        Which::Member,
        "{ taken_out = [\"primary_key\", \"notify_key\"] }",
    )
    .unwrap();
}

/// The words of the audit row of a `Set` that takes settings out name them first, and show the
/// table with no `taken_out`. Any other `Set` has none of its own. Break: the summary of the raw value.
#[test]
fn the_summary_names_the_settings_taken_out() {
    let path = Path::new("zones/catalog/zone.toml");
    let said = taken_out_summary(
        path,
        "member",
        "{ min_refresh = 600, taken_out = [\"primary_key\"] }",
    )
    .unwrap();
    assert!(!said.contains(TAKEN_OUT), "{said}");
    assert!(said.contains("min_refresh = 600"), "{said}");
    assert!(
        said.starts_with(
            "take out member.primary_key in zones/catalog/zone.toml, and set member to "
        ),
        "{said}"
    );
    let said = taken_out_summary(
        path,
        "group",
        "[{ name = \"a\" }, { name = \"b\", taken_out = [\"transfer\"] }]",
    )
    .unwrap();
    assert!(said.starts_with("take out group[1].transfer in "), "{said}");
    assert_eq!(
        taken_out_summary(path, "member", "{ min_refresh = 600 }"),
        None
    );
    assert_eq!(taken_out_summary(path, "min_refresh", "600"), None);
}
