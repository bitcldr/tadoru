//! The edits that every settings file takes: an `Unset` of a key of a table inside a
//! table, in each layout, and a `Set` of a key at the value that the file holds in another
//! spelling, which keeps the text.
//!
//! Each test names the break of the code that fails it and its control.

use std::path::Path;

use super::*;

/// The text after an `Unset` of `setting` in `server.toml`, which holds no such keys: the edit
/// reads the layout, not the rules of the file.
fn unset(text: &str, setting: &str) -> Result<String, ConfigError> {
    unset_in_text(Path::new("server.toml"), text, setting, None)
}

/// An `Unset` of a key two tables deep takes the key out and keeps the rest, where the inner
/// table is a header, an inline table or dotted keys under the outer header. A key under a value
/// is refused by the full path of the value, and a key that the inner table does not hold is no
/// change. Breaks: the walk of one table, and `unset_inside` replaced by a refusal. Control: the
/// other key of the same table.
#[test]
fn an_unset_reaches_a_key_two_tables_deep() {
    for (text, left) in [
        ("[a.b]\nc = 1\nd = 2\n", "[a.b]\nd = 2\n"),
        ("[a]\nb = { c = 1, d = 2 }\n", "[a]\nb = { d = 2 }\n"),
        ("[a]\nb.c = 1\nb.d = 2\n", "[a]\nb.d = 2\n"),
    ] {
        let after = unset(text, "a.b.c").unwrap();
        let read: toml::Table = toml::from_str(&after).unwrap();
        let wanted: toml::Table = toml::from_str(left).unwrap();
        assert_eq!(read, wanted, "{text}: {after}");
        assert_eq!(unset(text, "a.b.nosuch").unwrap(), text, "{text}");
    }
    let refused = unset("[a]\nb = 5\n", "a.b.c").unwrap_err();
    assert!(refused.to_string().contains("one [a.b] table"), "{refused}");
}

/// A `Set` of a key that the file holds at the same value, in another spelling, keeps the text, its
/// comment included: `0x6` for `6`, and `'a'` for `"a"`, at the top of the file and in a table.
/// Break: `same_value` that never matches. Control: another value writes the key and keeps the
/// comment after it.
#[test]
fn a_set_of_the_same_value_keeps_the_text() {
    let path = Path::new("server.toml");
    let set = |text: &str, setting: &str, value: &str| {
        edit_text(
            path,
            text,
            &Edit::Set {
                path,
                setting,
                value,
            },
        )
        .unwrap()
    };
    let text = "max_retries = 0x6 # six\n\n[zones]\nserial = 'date'\n";
    assert_eq!(set(text, "max_retries", "6"), text);
    assert_eq!(set(text, "zones.serial", "\"date\""), text);
    let changed = set(text, "max_retries", "7");
    assert!(changed.starts_with("max_retries = 7 # six\n"), "{changed}");
}

/// An `Unset` of the last key of a dotted table keeps the table, as an empty inline table, so an
/// empty table that means something stays, inside a table and at the top of the file. Break: the dotted table left to go
/// with its last key. Control: the other settings of the file.
#[test]
fn the_last_key_of_a_dotted_table_keeps_the_table() {
    let text = "x = 1\n\n[a]\nb.c = 1\ne = 2\n";
    let after = unset(text, "a.b.c").unwrap();
    let read: toml::Table = toml::from_str(&after).unwrap();
    let wanted: toml::Table = toml::from_str("x = 1\n[a]\nb = {}\ne = 2\n").unwrap();
    assert_eq!(read, wanted, "{after}");
    // At the top of the file too: `a.b.c = 1` leaves `a.b = {}`.
    let after = unset("x = 1\na.b.c = 1\n", "a.b.c").unwrap();
    let read: toml::Table = toml::from_str(&after).unwrap();
    let wanted: toml::Table = toml::from_str("x = 1\na.b = {}\n").unwrap();
    assert_eq!(read, wanted, "{after}");
}

/// A `Set` of a key of an inline table, at the top or inside a table, writes the key in place, a
/// new key and a changed one, with the comment after the old value and every other setting kept. Break:
/// `under_inline` that never sends the key to `set_inside`, so the walk refuses the inline table.
/// Control: a key of a table that is no inline table, which the walk writes.
#[test]
fn a_set_writes_a_key_of_an_inline_table_in_place() {
    let path = Path::new("server.toml");
    let set = |text: &str, setting: &str, value: &str| {
        edit_text(
            path,
            text,
            &Edit::Set {
                path,
                setting,
                value,
            },
        )
    };
    let text = "x = 1\n\n[a]\nb = { c = 1, d = 2 } # kept\ne = 3\n";
    for (setting, value, wanted) in [
        ("a.b.c", "5", "x = 1\n[a]\nb = { c = 5, d = 2 }\ne = 3\n"),
        (
            "a.b.f",
            "6",
            "x = 1\n[a]\nb = { c = 1, d = 2, f = 6 }\ne = 3\n",
        ),
    ] {
        let after = set(text, setting, value).unwrap();
        let read: toml::Table = toml::from_str(&after).unwrap();
        let wanted: toml::Table = toml::from_str(wanted).unwrap();
        assert_eq!(read, wanted, "{setting}: {after}");
        assert!(after.contains("# kept"), "{after}");
        assert!(after.starts_with("x = 1\n\n[a]\n"), "{after}");
    }
    let after = set(text, "a.e", "4").unwrap();
    assert!(after.contains("e = 4"), "{after}");
    // An inline table at the top of the file takes the key in place too.
    let top = "x = 1\nzones = { retry = 60, refresh = 900 }\n";
    let after = set(top, "zones.retry", "90").unwrap();
    let read: toml::Table = toml::from_str(&after).unwrap();
    let wanted: toml::Table =
        toml::from_str("x = 1\nzones = { retry = 90, refresh = 900 }\n").unwrap();
    assert_eq!(read, wanted, "{after}");
    assert!(after.starts_with("x = 1\nzones = {"), "{after}");
}

/// An edit that `toml_edit` writes out whole keeps a file of CRLF as it was, byte for byte, but
/// for the lines that it changes, which take CRLF too: the unset of a key of an inline table, of
/// a dotted table, and the set of a key of an inline table. A byte order mark at the start stays,
/// though the edit is on the first line. Breaks: `splice` that hands back the text of `toml_edit`
/// whole, which writes LF alone, and a `splice` that drops the mark. Control: the lines before and
/// after the edit.
#[test]
fn an_edit_of_an_inner_table_keeps_the_crlf_of_the_file() {
    let path = Path::new("server.toml");
    let text = "# head\r\nx = 1\r\n\r\n[a]\r\nb = { c = 1, d = 2 }\r\ng.h = 1\r\ng.i = 2\r\ne = 3 # tail\r\n";
    let unset_inline = unset(text, "a.b.c").unwrap();
    let unset_dotted = unset(text, "a.g.h").unwrap();
    let set_inline = edit_text(
        path,
        text,
        &Edit::Set {
            path,
            setting: "a.b.d",
            value: "7",
        },
    )
    .unwrap();
    // A byte order mark at the start of the file stays, though the edit is on its first line.
    let marked = "\u{feff}b = { c = 1, d = 2 }\r\ne = 3\r\n";
    let after = unset(marked, "b.c").unwrap();
    assert!(after.starts_with("\u{feff}b = {"), "{after:?}");
    assert!(after.ends_with("e = 3\r\n"), "{after:?}");
    for after in [unset_inline, unset_dotted, set_inline] {
        assert!(
            after.starts_with("# head\r\nx = 1\r\n\r\n[a]\r\n"),
            "{after:?}"
        );
        assert!(after.ends_with("e = 3 # tail\r\n"), "{after:?}");
        assert!(
            !after.replace("\r\n", "").contains('\n'),
            "a bare line end: {after:?}"
        );
        assert_ne!(after, text);
    }
}
