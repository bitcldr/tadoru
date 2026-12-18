//! `update_forward` of a secondary in `GET /api/zones/{id}`: the `[[update.forward]]` rules that its
//! `zone.toml` writes, in the order of the file, `null` where it writes none, and an empty list for
//! `forward = []`. Each test reads the answer of the route by literal.

use super::*;

/// The rules by literal: `from` alone, `key` alone in lower case without its last dot, and both,
/// each absent where the rule names none. Break: `row_of` sends no rule.
#[tokio::test]
async fn the_rules_of_a_forward_are_named_by_literal() {
    let meta = format!(
        "{PLAIN_META}\n[[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n\n\
         [[update.forward]]\nkey = [\"Admin.Example.\"]\n\n\
         [[update.forward]]\nfrom = [\"198.51.100.7\"]\nkey = [\"a.example\", \"b.example\"]\n"
    );
    let served = served_with(Role::Viewer, &[("copy-test", &meta)]);
    let row = served.one().await;
    assert_eq!(
        row["secondary"]["update_forward"],
        json!([
            {"from": ["192.0.2.0/24"]},
            {"key": ["admin.example"]},
            {"from": ["198.51.100.7"], "key": ["a.example", "b.example"]},
        ]),
        "{row}"
    );
}

/// `update_forward` is `null`, and present, where the file writes no rule, and an empty list where
/// it writes `forward = []`. Breaks: `skip_serializing_if` on it, or `[]` read as none.
#[tokio::test]
async fn no_rule_is_null_and_an_empty_list_is_empty() {
    let served = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    let row = served.one().await;
    let secondary = row["secondary"].as_object().unwrap();
    assert_eq!(secondary.get("update_forward"), Some(&Value::Null), "{row}");
    let meta = format!("{PLAIN_META}[update]\nforward = []\n");
    let served = served_with(Role::Viewer, &[("copy-test", &meta)]);
    let row = served.one().await;
    assert_eq!(row["secondary"]["update_forward"], json!([]), "{row}");
}
