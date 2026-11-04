//! The two reads of `toml_text`, and the edits of `edit_text` that go through them: the texts on
//! which `toml_edit` 0.23.10 panics are refused, the comments of a valid file that hold such a text
//! are left alone, and a text that both readers take is edited to the same bytes as before.

use std::path::{Path, PathBuf};

use super::*;
use crate::{CommandError, Payload};

/// Texts on which the parser of `toml_edit` 0.23.10 panics: a dotted key over a value that it
/// recovered with no place in the text. The first is the smallest input of the fuzz target
/// `setting_write`.
const BROKEN: [&str; 3] = ["==\n.=", "a = =\na.b = 1\n", "value = 1\n==\n.=\n"];

/// The change of one setting of `file` in `text`: a `Set` of `value`, or an `Unset`.
fn edit(
    file: &str,
    text: &str,
    setting: &str,
    value: Option<&str>,
) -> Result<String, CommandError> {
    let path = PathBuf::from(file);
    let setting = setting.to_string();
    let payload = match value {
        Some(value) => Payload::Set {
            path,
            setting,
            value: value.to_string(),
        },
        None => Payload::Unset { path, setting },
    };
    crate::edit_text(&Path::new("/c").join(file), text, &payload)
}

/// The setting that a refusal names and its words, or a panic where `result` is no refusal.
fn refusal(result: Result<String, CommandError>) -> (Option<String>, String) {
    match result {
        Err(CommandError::Invalid(error)) => (error.setting, error.problem),
        other => panic!("not a refusal of the text: {other:?}"),
    }
}

#[test]
fn a_dotted_key_over_a_broken_value_is_refused_by_the_strict_reader() {
    for text in BROKEN {
        assert!(matches!(editable(text), Err(Unread::Strict(_))), "{text:?}");
        assert!(matches!(spanned(text), Err(Unread::Strict(_))), "{text:?}");
    }
    // The control: the same keys, with values that read.
    let read = editable("a = 1\nb.c = 2\n").unwrap();
    assert_eq!(read["b"]["c"].as_integer(), Some(2));
    let read = spanned("a = 1\nb.c = 2\n").unwrap();
    assert_eq!(read["a"].span(), Some(4..5));
}

/// The syntax of TOML 1.1, which both readers of the pinned versions take, is edited to the same
/// bytes as before the strict read: the escape `\e` and a time with no seconds. An `Unset` cuts
/// the text, so it keeps an inline table over two lines with a trailing comma too.
///
/// A `Set` writes the document out again, and `toml_edit` 0.23.10 writes that inline table as
/// `{\n\n  a = 1}`: the same value, with the comma gone and a line end moved. It did so before the
/// strict read as well, because the document is the same. The bytes are held here, so the move of
/// `toml_edit` (`04-command-write-path.md`) sees what it changes.
#[test]
fn a_text_of_toml_one_point_one_is_edited_to_the_same_bytes() {
    let rest = "escape = \"\\e[0m\"\nat = 07:32\n";
    let inline = "t = {\n  a = 1,\n}\n";
    let text = format!("max_retries = 3\n{inline}{rest}");
    assert_eq!(
        edit("server.toml", &text, "max_retries", Some("5")).unwrap(),
        format!("max_retries = 5\nt = {{\n\n  a = 1}}\n{rest}")
    );
    let text = format!("max_retries = 3\n{rest}");
    assert_eq!(
        edit("server.toml", &text, "max_retries", Some("5")).unwrap(),
        format!("max_retries = 5\n{rest}")
    );
    let text = format!("max_retries = 3\n{inline}{rest}");
    assert_eq!(
        edit("server.toml", &text, "max_retries", None).unwrap(),
        format!("# max_retries = 2\n{inline}{rest}")
    );
}

/// Each broken text, as the text of each file that takes settings, is the refusal of its content
/// for a `Set` and an `Unset` of one value and of an array of tables, and no panic.
#[test]
fn a_file_text_with_a_dotted_key_over_a_broken_value_is_refused() {
    let files = [
        (
            "server.toml",
            "max_retries",
            "forward",
            "[{ suffix = \"lan\", to = [\"192.0.2.1\"] }]",
        ),
        (
            "node.toml",
            "acme_directory",
            "acme_names",
            "[\"a.example\"]",
        ),
        (
            "blocking.toml",
            "refresh_hours",
            "allow",
            "[{ name = \"a.example\" }]",
        ),
        (
            "zones/home/zone.toml",
            "notify",
            "transfer.allow",
            "[{ from = [\"192.0.2.53\"] }]",
        ),
        (
            "clients.toml",
            "name",
            "client",
            "[{ name = \"tv\", addresses = [\"192.0.2.20\"] }]",
        ),
    ];
    for (file, scalar, list, entries) in files {
        for text in BROKEN {
            for (setting, value) in [
                (scalar, Some("1")),
                (scalar, None),
                (list, Some(entries)),
                (list, None),
            ] {
                let (named, words) = refusal(edit(file, text, setting, value));
                assert_eq!(
                    named.as_deref(),
                    Some("content"),
                    "{file} {setting} {value:?} {text:?}"
                );
                assert!(words.contains("TOML parse error at line"), "{words}");
            }
        }
    }
}

/// A value whose dotted key reaches over a broken value is the refusal of that setting: a value of
/// one setting, and a list of tables, which `blocks::entries_of` reads before the file.
#[test]
fn a_value_with_a_dotted_key_over_a_broken_value_is_refused() {
    let text = "max_retries = 3\n";
    let (named, words) = refusal(edit(
        "server.toml",
        text,
        "max_retries",
        Some("=\nvalue.a = 1"),
    ));
    assert_eq!(named.as_deref(), Some("max_retries"));
    assert!(
        words.contains("is not a value this file can hold"),
        "{words}"
    );
    let (named, words) = refusal(edit(
        "server.toml",
        text,
        "forward",
        Some("[{ suffix = \"lan\" }]\n==\n.="),
    ));
    assert_eq!(named.as_deref(), Some("forward"));
    assert!(words.contains("takes a list of tables"), "{words}");
}

/// An `Unset` of a setting whose file comments it out twice, in lines that do not read as TOML
/// once the `#` is off, takes the setting out and keeps both comments. The documented line of the
/// default file does not come back, because the file holds a commented line of the key already.
/// The two comment lines together are the text on which `toml_edit` 0.23.10 panicked. The control,
/// the first comment line alone, gives the same kind of result.
#[test]
fn an_unset_beside_commented_lines_that_do_not_read_takes_the_setting_out() {
    let cases = [
        (
            "server.toml",
            "max_retries",
            "",
            "max_retries = 3\n",
            "# max_retries = =\n",
            "# max_retries.a = 1\n",
        ),
        (
            "node.toml",
            "acme_directory",
            "",
            "acme_directory = \"letsencrypt\"\n",
            "# acme_directory = =\n",
            "# acme_directory.a = 1\n",
        ),
        (
            "blocking.toml",
            "refresh_hours",
            "",
            "refresh_hours = 12\n",
            "# refresh_hours = =\n",
            "# refresh_hours.a = 1\n",
        ),
        // The key of a table, under its live header, which stays.
        (
            "server.toml",
            "zones.default_ttl",
            "[zones]\n",
            "default_ttl = 300\n",
            "# default_ttl = =\n",
            "# default_ttl.a = 1\n",
        ),
        // A commented value over several lines that never closes: each longer candidate is read
        // too, up to the last comment line.
        (
            "server.toml",
            "max_retries",
            "",
            "max_retries = 3\n",
            "# max_retries = [\n#   1,\n",
            "# max_retries = =\n# max_retries.a = 1\n",
        ),
    ];
    for (file, setting, header, live, first, second) in cases {
        let text = format!("{header}{live}{first}{second}");
        assert_eq!(
            edit(file, &text, setting, None).unwrap(),
            format!("{header}{first}{second}"),
            "{file} {setting}"
        );
        let control = format!("{header}{live}{first}");
        assert_eq!(
            edit(file, &control, setting, None).unwrap(),
            format!("{header}{first}"),
            "{file} {setting}, the control"
        );
    }
}

/// A text that both readers take is edited to the same bytes as before the strict read: dotted
/// and implicit tables, an array over several lines with a trailing comma, escapes, dates and
/// times, and an array nested deep. A `Set` writes the value in place, and an `Unset` brings back
/// the documented line of the default file in the place of the setting.
#[test]
fn a_text_that_both_readers_take_is_edited_to_the_same_bytes() {
    let rest = "a.b.c = 1\n\
                list = [\n  1,\n  2,\n]\n\
                nested = [[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]\n\
                [x.y]\n\
                z = \"\\u00e9\\t\\\"q\\\"\" # after\n\
                raw = 'C:\\path'\n\
                when = 1979-05-27T07:32:00Z\n\
                local = 1979-05-27T07:32:00\n\
                day = 1979-05-27\n\
                at = 07:32:00.5\n\
                [x.y.deeper]\n\
                k = true\n";
    let text = format!("# why\nmax_retries = 3 # three\n{rest}");
    assert_eq!(
        edit("server.toml", &text, "max_retries", Some("5")).unwrap(),
        format!("# why\nmax_retries = 5 # three\n{rest}")
    );
    assert_eq!(
        edit("server.toml", &text, "max_retries", None).unwrap(),
        format!("# why\n# max_retries = 2\n{rest}")
    );
    // A key of a table under an implicit one, which the document edit writes in place, with the
    // comment after its value.
    assert_eq!(
        edit("server.toml", &text, "x.y.z", Some("\"w\"")).unwrap(),
        text.replace(
            "z = \"\\u00e9\\t\\\"q\\\"\" # after\n",
            "z = \"w\" # after\n"
        )
    );
}

/// An array nested past the bound of both readers is refused as content, before the strict read
/// and after it.
#[test]
fn an_array_nested_past_the_bound_of_the_readers_is_refused() {
    let deep = format!(
        "max_retries = 3\nv = {}1{}\n",
        "[".repeat(100),
        "]".repeat(100)
    );
    for value in [Some("5"), None] {
        let (named, _) = refusal(edit("server.toml", &deep, "max_retries", value));
        assert_eq!(named.as_deref(), Some("content"));
    }
}
