use std::path::Path;

use serde_json::{Value as Json, json};

use super::HIDDEN;
use crate::changes::{Side, changes_between, setting_values};

const S: &str = "tadoru-sentinel-t51";

fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

/// The values of each setting that differs in `file`, as `(name, before, after)`.
fn values(file: &str, before: &str, after: &str) -> Vec<(String, Option<Json>, Option<Json>)> {
    setting_values(
        Path::new(file),
        Some(before.as_bytes()),
        Some(after.as_bytes()),
    )
    .expect("both texts read")
    .into_iter()
    .map(|one| (one.setting, one.before, one.after))
    .collect()
}

/// The names that a row of the ledger keeps for `file`.
fn names(file: &str, before: &str, after: &str) -> Vec<String> {
    let mut old = Side::new();
    let digest = |text: &str| crate::file_set::digest_of(text.as_bytes());
    old.insert(file.into(), digest(before), Some(before.as_bytes()));
    let mut new = Side::new();
    new.insert(file.into(), digest(after), Some(after.as_bytes()));
    let changes = changes_between(&old, &new);
    changes.files[0].settings.clone().expect("the names")
}

/// The values before and after of a setting of transfers over TLS show a pin, a network and a flag
/// where each decodes, and the fixed words in place of every other value, of each TSIG key name
/// of a rule, and of a key inside such a setting that no file holds, at any depth: in
/// `server.toml`, in `zone.toml`, in `group` and `member` of a catalog. A row of the ledger names
/// such a key by the setting above it. Controls: a value of another setting repeats the sentinel,
/// and a valid pin and network show. Breaks: the comparison with no rule of a history, a rule that
/// keeps a key name, or one that keeps a key that no file holds.
#[test]
fn a_history_shows_a_value_of_xot_where_it_decodes_alone() {
    let (good, other) = (pin(1), pin(2));
    let rule = |extra: &str| {
        format!(
            "[[zones.transfer.allow]]\nfrom = [\"10.0.0.0/8\", \"{S}\"]\nkey = [\"{S}.key\"]\n\
             encrypted = true\nclient_certificate = [\"{good}\", \"{S}\"]\n{extra}"
        )
    };
    let shown = values("server.toml", "max_retries = 2\n", &rule(""));
    assert_eq!(
        shown,
        [
            (String::from("max_retries"), Some(json!(2)), None),
            (
                String::from("zones.transfer.allow"),
                None,
                Some(json!([{
                    "from": ["10.0.0.0/8", HIDDEN],
                    "key": [HIDDEN],
                    "encrypted": true,
                    "client_certificate": [good, HIDDEN],
                }]))
            ),
        ]
    );
    // A key that no file holds inside a rule hides the rule, and inside `transfer` the table.
    let shown = values("server.toml", &rule(""), &rule(&format!("{S} = 1\n")));
    assert_eq!(shown[0].2, Some(json!([HIDDEN])), "{shown:?}");
    let table = format!("[zones.transfer]\n{S} = 1\n");
    let shown = values("server.toml", "", &table);
    assert_eq!(
        shown,
        [(String::from("zones.transfer"), None, Some(json!(HIDDEN)))]
    );
    assert_eq!(names("server.toml", "", &table), ["zones.transfer"]);
    // Two such keys show as one setting, with each side that either holds.
    let two = format!("[zones.transfer]\n{S}a = 1\n{S}b = 2\n");
    let shown = values(
        "server.toml",
        &format!("[zones.transfer]\n{S}a = 0\n"),
        &two,
    );
    assert_eq!(
        shown,
        [(
            String::from("zones.transfer"),
            Some(json!(HIDDEN)),
            Some(json!(HIDDEN))
        )]
    );
    // The pins and the flag of a secondary.
    let zone = |pins: &str, flag: &str| {
        format!(
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
             primary_pins = {pins}\nprimary_client_certificate = {flag}\n"
        )
    };
    let shown = values(
        "zones/corp/zone.toml",
        &zone(&format!("[\"{good}\"]"), "true"),
        &zone(&format!("[\"{other}\", \"{S}\"]"), &format!("\"{S}\"")),
    );
    assert_eq!(
        shown,
        [
            (
                String::from("primary_client_certificate"),
                Some(json!(true)),
                Some(json!(HIDDEN))
            ),
            (
                String::from("primary_pins"),
                Some(json!([good])),
                Some(json!([other, HIDDEN]))
            ),
        ]
    );
    // `group` and `member` of a catalog, a list of tables and a table.
    let catalog = format!(
        "name = \"catalog.example\"\nkind = \"secondary_catalog\"\n\
         [[group]]\nname = \"a\"\n[[group.transfer.allow]]\nkey = [\"{S}\"]\n\
         [member]\n[[member.transfer.allow]]\nclient_certificate = [\"{S}\"]\n\
         [member.transfer.{S}]\nx = 1\n"
    );
    let shown = values("zones/catalog/zone.toml", "", &catalog);
    let text = format!("{shown:?}");
    assert!(!text.contains(S), "{text}");
    assert_eq!(
        shown[0],
        (
            String::from("group"),
            None,
            Some(json!([{"name": "a", "transfer": {"allow": [{"key": [HIDDEN]}]}}]))
        )
    );
    assert!(
        shown
            .iter()
            .any(|one| one.0 == "member.transfer" && one.2 == Some(json!(HIDDEN))),
        "{text}"
    );
    let named = names("zones/catalog/zone.toml", "", &catalog);
    assert!(!format!("{named:?}").contains(S), "{named:?}");
    // Controls: the values of other settings stay whole.
    let shown = values(
        "server.toml",
        "",
        &format!("max_retries = \"{S}\"\n[forward.{S}]\nx = 1\n"),
    );
    assert!(format!("{shown:?}").contains(S), "{shown:?}");
    assert!(names("server.toml", "", &format!("[forward.{S}]\nx = 1\n"))[0].contains(S));
}

/// A name of a setting outside the settings of transfers over TLS whose key has the name of one in
/// a quoted key that holds a dot, such as `"a.transfer"`, is no such setting, and shows whole.
/// Break: the name split at each dot.
#[test]
fn a_quoted_key_with_a_dot_is_one_key() {
    let shown = values(
        "server.toml",
        "",
        &format!("[forward.\"a.transfer\"]\nx = \"{S}\"\n"),
    );
    assert!(format!("{shown:?}").contains(S), "{shown:?}");
}

/// A file whose header and dotted keys together make a name past the depth that the parser of a
/// key path reads, 90 keys, is judged by the keys of its parse: a key under `transfer` that no file
/// holds shows as `zones.transfer` in the names of a row and in the values, never as itself. The
/// name stays inside the 256 bytes that a row keeps.
/// Control: the same depth outside transfers keeps the whole name, which no key parser reads back.
/// Break: the name read back by the parser of a key path, and shown whole where it does not read.
#[test]
fn a_name_past_the_depth_of_the_key_parser_is_judged_by_its_keys() {
    let deep = |table: &str| {
        // Keys of one letter, so the name stays inside the bound of the name that a row keeps.
        format!("[{table}{}]\n{}{S} = 1\n", ".a".repeat(60), "b.".repeat(28))
    };
    let text = deep("zones.transfer");
    assert_eq!(names("server.toml", "", &text), ["zones.transfer"]);
    assert_eq!(
        values("server.toml", "", &text),
        [(String::from("zones.transfer"), None, Some(json!(HIDDEN)))]
    );
    let control = names("server.toml", "", &deep("forward"));
    assert!(control[0].ends_with(S), "{control:?}");
    assert!(toml_edit::Key::parse(&control[0]).is_err(), "{control:?}");
}
