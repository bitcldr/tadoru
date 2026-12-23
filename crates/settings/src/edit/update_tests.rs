//! The edit of `[update]` of `zone.toml`: `update.allow` written as `[[update.allow]]` blocks, an
//! empty list that takes them out and leaves the rest of `[update]`, the two intervals of
//! `[update.aging]` as keys, and a list that checks to the rules of the file, which keeps the text.
//!
//! Each test names the break of the code that fails it and its control.

use std::path::Path;

use super::*;

/// The path of a `zone.toml`, which chooses the rules of the file.
const PATH: &str = "zones/home/zone.toml";

/// The head of the file, before its `[update]`.
const HEAD: &str = "name = \"home.arpa\"\n";

/// One rule, as a file writes it.
const RULE: &str =
    "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"home.arpa\"]\ntypes = [\"*\"]\n";

/// The text after `update.allow` takes `value`, or is unset for `None`.
fn rules(text: &str, value: Option<&str>) -> Result<String, ConfigError> {
    let path = Path::new(PATH);
    let edit = match value {
        Some(value) => Edit::Set {
            path,
            setting: "update.allow",
            value,
        },
        None => Edit::Unset {
            path,
            setting: "update.allow",
        },
    };
    edit_text(path, text, &edit)
}

/// The text after an `Unset` of `setting`.
fn unset(text: &str, setting: &str) -> Result<String, ConfigError> {
    let path = Path::new(PATH);
    edit_text(path, text, &Edit::Unset { path, setting })
}

/// A list writes one block per entry with the keys in the order of the rules, after the head, and
/// the file checks. Break: `update.allow` out of the arrays of `zone.toml`, so the list is written
/// as an inline value. Control: the check of the text written.
#[test]
fn a_list_writes_the_blocks_of_update_allow() {
    let value = "[{ types = [\"A\"], names = [\"home.arpa\"], udp = false, from = [\"192.0.2.0/24\"] }, \
                 { key = [\"ddns.example\"], names = [\"*.home.arpa\"], types = [\"*\"] }]";
    let text = rules(HEAD, Some(value)).unwrap();
    assert_eq!(
        text,
        format!(
            "{HEAD}\n[[update.allow]]\nfrom = [\"192.0.2.0/24\"]\nnames = [\"home.arpa\"]\n\
             types = [\"A\"]\nudp = false\n\n[[update.allow]]\nkey = [\"ddns.example\"]\n\
             names = [\"*.home.arpa\"]\ntypes = [\"*\"]\n"
        )
    );
    crate::check_file(Path::new(PATH), &text).unwrap();
}

/// `[]` and an `Unset` take the blocks out and keep `[update.aging]`, which the check then refuses
/// as `[update]` with no rule, by `update.allow`. With nothing else under `[update]`, they leave
/// the head alone, and the file checks with no policy, also where a person wrote an `[update]`
/// header. Breaks: `Emptied::KeepsTable`, which writes an `[update]` header for `[]` and takes
/// `[update.aging]` out with an `Unset`, `Emptied::BlocksGo`, which leaves the bare header, and a
/// header that goes though `[update.aging]` stands under it. Control: the two leave one text.
#[test]
fn an_empty_list_takes_the_blocks_out_and_keeps_aging() {
    let aging = "\n[update.aging]\nrefresh_interval = \"36h\"\n";
    let with_aging = format!("{HEAD}\n{RULE}{aging}");
    let emptied = [Some("[]"), None].map(|value| rules(&with_aging, value).unwrap());
    assert_eq!(emptied[0], emptied[1]);
    assert!(!emptied[0].contains("[[update.allow]]"), "{}", emptied[0]);
    assert!(emptied[0].contains(aging.trim_start()), "{}", emptied[0]);
    let refused = crate::check_file(Path::new(PATH), &emptied[0]).unwrap_err();
    assert_eq!(
        refused.setting.as_deref(),
        Some("update.allow"),
        "{refused}"
    );
    assert!(refused.to_string().contains("holds no rule"), "{refused}");

    let alone = format!("{HEAD}\n{RULE}");
    let emptied = [Some("[]"), None].map(|value| rules(&alone, value).unwrap());
    assert_eq!(emptied[0], emptied[1]);
    assert!(!emptied[0].contains("update"), "{}", emptied[0]);
    crate::check_file(Path::new(PATH), &emptied[0]).unwrap();

    // An `[update]` header with nothing else under it goes with the blocks, for `[]` and an
    // `Unset`, so the zone takes no update. One with `[update.aging]` under it stays.
    for value in [Some("[]"), None] {
        let text = rules(&format!("{HEAD}\n# rules\n[update]\n\n{RULE}"), value).unwrap();
        assert!(!text.contains("update"), "{value:?}: {text}");
        assert!(text.contains("# rules"), "{value:?}: {text}");
        crate::check_file(Path::new(PATH), &text).unwrap();
        let text = rules(&format!("{HEAD}\n[update]\n{RULE}{aging}"), value).unwrap();
        assert!(text.contains("[update]\n"), "{value:?}: {text}");
        assert!(text.contains(aging.trim_start()), "{value:?}: {text}");
    }
}

/// An `Unset` of `update.aging` takes the table out whole, in each layout: a header, an inline
/// table and dotted keys under `[update]`. Beside a rule, `[update]` stays. With no rule, an
/// `[update]` with nothing left goes too, so a body with `[]` for `update.allow` and `null` for
/// `update.aging` leaves a file that checks with no policy, in either order. A file with no aging
/// comes back as it is. Break: `update.aging` refused as a table, as every table is.
#[test]
fn an_unset_of_aging_takes_the_table_out_whole() {
    let layouts = [
        "\n[update.aging]\nrefresh_interval = \"36h\"\n",
        "\n[update]\naging = { refresh_interval = \"36h\" }\n",
        "\n[update]\naging.refresh_interval = \"36h\"\n",
    ];
    for layout in layouts {
        let text = format!("{HEAD}{layout}\n{RULE}");
        let after = unset(&text, "update.aging").unwrap();
        assert!(!after.contains("aging"), "{layout}: {after}");
        assert!(after.contains("[[update.allow]]"), "{layout}: {after}");
        crate::check_file(Path::new(PATH), &after).unwrap();
        let alone = format!("{HEAD}{layout}");
        let after = unset(&alone, "update.aging").unwrap();
        assert_eq!(after.trim_end(), HEAD.trim_end(), "{layout}");
        for order in [
            ["update.aging", "update.allow"],
            ["update.allow", "update.aging"],
        ] {
            let mut at = text.clone();
            for setting in order {
                at = match setting {
                    "update.allow" => rules(&at, Some("[]")).unwrap(),
                    _ => unset(&at, setting).unwrap(),
                };
            }
            assert!(!at.contains("update"), "{layout} {order:?}: {at}");
            crate::check_file(Path::new(PATH), &at).unwrap();
        }
    }
    let none = format!("{HEAD}\n{RULE}");
    assert_eq!(unset(&none, "update.aging").unwrap(), none);
    assert_eq!(unset(HEAD, "'update'.aging").unwrap(), HEAD);
}

/// A list of inline tables under `[update]`, as `allow = [{ ... }]`, gives way to blocks: the same
/// list keeps the text, another writes blocks, and `[]` takes the line and the bare header out.
/// Break: the inline list refused as a layout that blocks do not replace.
#[test]
fn an_inline_list_of_rules_gives_way_to_blocks() {
    let text = format!(
        "{HEAD}\n[update]\nallow = [{{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }}]\n"
    );
    let same = "[{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }]";
    assert_eq!(rules(&text, Some(same)).unwrap(), text);
    let other = same.replace("192.0.2.1", "192.0.2.2");
    let changed = rules(&text, Some(&other)).unwrap();
    assert!(!changed.contains("allow = ["), "{changed}");
    assert!(
        changed.contains("[[update.allow]]\nfrom = [\"192.0.2.2\"]"),
        "{changed}"
    );
    crate::check_file(Path::new(PATH), &changed).unwrap();
    let emptied = rules(&text, Some("[]")).unwrap();
    assert!(!emptied.contains("update"), "{emptied}");
    crate::check_file(Path::new(PATH), &emptied).unwrap();
}

/// A `Set` of a key that the file holds at the same value, in another spelling, keeps the text:
/// `'36h'` for `"36h"`, and `0x10` for `16`. Break: `same_value` that never matches. Control:
/// another value writes the key.
#[test]
fn a_set_of_the_same_value_keeps_the_text() {
    let path = Path::new(PATH);
    let text = format!("{HEAD}\n{RULE}\n[update.aging]\nrefresh_interval = '36h' # by hand\n");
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
    assert_eq!(set(&text, "update.aging.refresh_interval", "\"36h\""), text);
    let changed = set(&text, "update.aging.refresh_interval", "\"48h\"");
    assert!(
        changed.contains("refresh_interval = \"48h\" # by hand"),
        "{changed}"
    );
    let ttl = format!("{HEAD}default_ttl = 0x10\n");
    assert_eq!(set(&ttl, "default_ttl", "16"), ttl);
    assert!(set(&ttl, "default_ttl", "17").contains("default_ttl = 17"));
}

/// An `Unset` of one interval of `[update.aging]` takes that key out and keeps the other and the
/// table, in any spelling of the key path, in a header, an inline table and dotted keys under
/// `[update]`. `update` and any other name under it but `aging` stay tables, which an `Unset`
/// refuses whole. A key under a value is refused by the full path of the value. Break:
/// `names_a_table` that counts every name under `update`, so the interval is refused. Control:
/// the other interval of the same text.
#[test]
fn an_interval_is_a_key_and_the_tables_stay_tables() {
    let text = format!(
        "{HEAD}\n{RULE}\n[update.aging]\nno_refresh_interval = \"2d\"\nrefresh_interval = \"3d\"\n"
    );
    for setting in [
        "update.aging.refresh_interval",
        "'update'.\"aging\".refresh_interval",
    ] {
        let after = unset(&text, setting).unwrap();
        assert!(
            after.ends_with("[update.aging]\nno_refresh_interval = \"2d\"\n"),
            "{setting}: {after}"
        );
        crate::check_file(Path::new(PATH), &after).unwrap();
    }
    let after = unset(&text, "update.aging.no_refresh_interval").unwrap();
    assert!(
        after.ends_with("[update.aging]\nrefresh_interval = \"3d\"\n"),
        "{after}"
    );
    for setting in ["update", "update.lifetime", "'update'.\"lifetime\""] {
        let refused = unset(&text, setting).unwrap_err();
        assert!(
            refused.to_string().contains("is a table of this file"),
            "{setting}: {refused}"
        );
    }
    for (layout, left) in [
        (
            "[update]\naging = { no_refresh_interval = \"2d\", refresh_interval = \"3d\" }\n",
            "aging = { no_refresh_interval = \"2d\"",
        ),
        (
            "[update]\naging.no_refresh_interval = \"2d\"\naging.refresh_interval = \"3d\"\n",
            "aging.no_refresh_interval = \"2d\"\n",
        ),
    ] {
        let text = format!("{HEAD}\n{layout}\n{RULE}");
        let after = unset(&text, "update.aging.refresh_interval").unwrap();
        assert!(after.contains(left), "{after}");
        assert!(!after.contains("3d"), "{after}");
        assert!(after.contains(RULE), "{after}");
        crate::check_file(Path::new(PATH), &after).unwrap();
    }
    let refused = unset(
        &format!("{HEAD}\n[update]\naging = 5\n"),
        "update.aging.refresh_interval",
    )
    .unwrap_err();
    assert!(
        refused.to_string().contains("one [update.aging] table"),
        "{refused}"
    );
    assert!(names_a_table(Path::new(PATH), "update.aging"));
    assert!(!names_a_table(
        Path::new(PATH),
        "update.aging.refresh_interval"
    ));
    assert!(!names_a_table(Path::new("server.toml"), "update"));
}

/// A list that checks to the rules of the file keeps the text as it is, though it spells a
/// network, a key, a name and a type in other forms, and leaves out a `udp` at the value that
/// applies. Break: `same_update_rules` that sees a change in every list. Control: a rule that
/// differs in one type writes the blocks, and the aging after them stays.
#[test]
fn a_list_that_checks_to_the_rules_of_the_file_keeps_the_text() {
    let text = format!(
        "{HEAD}\n# by hand\n[[update.allow]]\nfrom = [\"2001:DB8::/32\"]\nkey = [\"DDNS.example.\"]\n\
         names = [\"home.arpa\"]\ntypes = [\"a\"]\nudp = true\n\n[update.aging]\n"
    );
    let same = "[{ from = [\"2001:db8::/32\"], key = [\"ddns.example\"], names = [\"HOME.arpa.\"], \
                types = [\"A\"] }]";
    assert_eq!(rules(&text, Some(same)).unwrap(), text);
    let other = same.replace("[\"A\"]", "[\"AAAA\"]");
    let changed = rules(&text, Some(&other)).unwrap();
    assert_ne!(changed, text);
    assert!(
        changed.contains("# by hand\n[[update.allow]]\n"),
        "{changed}"
    );
    assert!(changed.contains("types = [\"AAAA\"]"), "{changed}");
    assert!(changed.ends_with("[update.aging]\n"), "{changed}");
    // Each key of a rule counts alone: `udp` and `key`.
    for other in [
        same.replace(" }]", ", udp = false }]"),
        same.replace("ddns.example", "other.example"),
    ] {
        assert_ne!(rules(&text, Some(&other)).unwrap(), text, "{other}");
    }
}

/// A primary whose `[update]` is one inline table, `update = { allow = [...], aging = {...} }`: the
/// same list keeps the text, and `[]` for `update.allow` with `update.aging` taken out closes the
/// zone in either order, the parent going once it is empty, with the keys beside it kept. A list
/// is written inline, in place. Break: `inline_in_text` that never writes, so the inline table is
/// refused as a layout. Control: the check of each text with no policy at the end.
#[test]
fn an_inline_update_table_takes_each_change() {
    let text = format!(
        "{HEAD}default_ttl = 900\nupdate = {{ allow = [{{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }}], aging = {{ refresh_interval = \"3d\" }} }}\nserial = \"date\"\n"
    );
    let same = "[{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }]";
    assert_eq!(rules(&text, Some(same)).unwrap(), text);
    let other = same.replace("192.0.2.1", "192.0.2.2");
    let changed = rules(&text, Some(&other)).unwrap();
    assert!(changed.contains("192.0.2.2"), "{changed}");
    assert!(changed.contains("refresh_interval = \"3d\""), "{changed}");
    crate::check_file(Path::new(PATH), &changed).unwrap();
    for order in [
        ["update.aging", "update.allow"],
        ["update.allow", "update.aging"],
    ] {
        let mut at = text.clone();
        for setting in order {
            at = match setting {
                "update.allow" => rules(&at, Some("[]")).unwrap(),
                _ => unset(&at, setting).unwrap(),
            };
        }
        assert!(!at.contains("update"), "{order:?}: {at}");
        assert!(at.contains("default_ttl = 900\n"), "{order:?}: {at}");
        assert!(at.contains("serial = \"date\"\n"), "{order:?}: {at}");
        crate::check_file(Path::new(PATH), &at).unwrap();
    }
}

/// `null` for the one dotted interval of aging under `[update]` keeps an empty aging table, so the
/// zone still ages, with the rules kept. `null` for `update.aging` in a file of CRLF takes the
/// table out and leaves every other line as it was. Breaks: the dotted table left to go with its
/// last key, and `splice` that hands back the text of `toml_edit` whole. Control: the check of
/// each text.
#[test]
fn an_interval_reset_keeps_aging_and_crlf() {
    let text = format!("{HEAD}\n[update]\naging.refresh_interval = \"3d\"\n\n{RULE}");
    let after = unset(&text, "update.aging.refresh_interval").unwrap();
    assert!(after.contains(RULE), "{after}");
    let raw: crate::raw::Zone = toml::from_str(&after).unwrap();
    let aging = raw
        .update
        .and_then(|update| update.aging)
        .expect("aging stays");
    assert!(aging.refresh_interval.is_none() && aging.no_refresh_interval.is_none());
    crate::check_file(Path::new(PATH), &after).unwrap();

    let crlf = format!("{HEAD}\n{RULE}\n[update.aging]\nrefresh_interval = \"3d\"\n\n# end\n")
        .replace('\n', "\r\n");
    let after = unset(&crlf, "update.aging").unwrap();
    assert!(!after.contains("aging"), "{after:?}");
    assert!(
        after.starts_with(&format!("{HEAD}\n{RULE}").replace('\n', "\r\n")),
        "{after:?}"
    );
    assert!(after.ends_with("# end\r\n"), "{after:?}");
    assert!(!after.replace("\r\n", "").contains('\n'), "{after:?}");
}

/// A new `update.allow` in an inline table over several lines keeps the line breaks and the
/// comment above its key, and so does an empty list, which takes the key out. Break: the key made
/// anew by the insert of the list.
#[test]
fn a_list_in_an_inline_update_table_keeps_the_lines_around_it() {
    let rule = "[{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }]";
    let text = format!(
        "{HEAD}update = {{\n  # lan only\n  allow = {rule},\n  aging = {{ refresh_interval = \
         \"3d\" }},\n}}\n"
    );
    let other = rule.replace("192.0.2.1", "192.0.2.2");
    assert_eq!(
        rules(&text, Some(&other)).unwrap(),
        text.replace("192.0.2.1", "192.0.2.2")
    );
    assert_eq!(
        rules(&text, Some("[]")).unwrap(),
        text.replace(&format!("  allow = {rule},\n"), "")
    );
}

/// An `Unset` of a key of an inline table takes out its line and the comment after it, and keeps
/// the comments of the keys around it: the last key, a middle one, the first one, a last one with
/// no comma after it, and a table on one line. Break: the text before the key removed with it.
#[test]
fn an_unset_in_an_inline_table_keeps_the_comments_of_other_keys() {
    let aging = |lines: &str| format!("{HEAD}[update]\naging = {{\n{lines}}}\n");
    assert_eq!(
        unset(
            &aging("  no_refresh_interval = \"2d\", # two\n  refresh_interval = \"3d\",\n"),
            "update.aging.refresh_interval"
        )
        .unwrap(),
        aging("  no_refresh_interval = \"2d\", # two\n")
    );
    let file = Path::new("server.toml");
    let zones =
        |text: &str, key: &str| unset_in_text(file, text, &format!("zones.{key}"), None).unwrap();
    let table = |lines: &str| format!("zones = {{\n{lines}}}\n");
    let three = table(
        "  # a\n  default_ttl = 1, # one\n  # b\n  retry = 2, # two\n  refresh = 3, # three\n",
    );
    assert_eq!(
        zones(&three, "retry"),
        table("  # a\n  default_ttl = 1, # one\n  # b\n  refresh = 3, # three\n")
    );
    assert_eq!(
        zones(&three, "default_ttl"),
        table("  # a\n  # b\n  retry = 2, # two\n  refresh = 3, # three\n")
    );
    assert_eq!(
        zones(&three, "refresh"),
        table("  # a\n  default_ttl = 1, # one\n  # b\n  retry = 2, # two\n")
    );
    assert_eq!(
        zones(&table("  retry = 2, # two\n  refresh = 3\n"), "refresh"),
        table("  retry = 2 # two\n")
    );
    let line = "zones = { retry = 2, refresh = 3 }\n";
    assert_eq!(zones(line, "refresh"), "zones = { retry = 2 }\n");
    assert_eq!(zones(line, "retry"), "zones = { refresh = 3 }\n");
}

/// A `Set` of a table that an inline table writes as dotted keys, such as `update.aging`, writes
/// the table as sent. Break: the dotted table taken for a value with a place of its own.
#[test]
fn a_set_of_a_dotted_table_in_an_inline_table_writes_the_table() {
    let text = format!("{HEAD}update = {{ aging.refresh_interval = \"3d\" }}\n");
    let path = Path::new(PATH);
    let edit = Edit::Set {
        path,
        setting: "update.aging",
        value: "{ refresh_interval = \"7d\" }",
    };
    assert_eq!(
        edit_text(path, &text, &edit).unwrap(),
        format!("{HEAD}update = {{ aging = {{ refresh_interval = \"7d\" }} }}\n")
    );
}

/// An `Unset` of `update.aging` in an inline table over several lines keeps the comment after the
/// entry before it. Break: the key taken out with the text before it.
#[test]
fn an_unset_of_aging_in_an_inline_table_keeps_the_comment_before_it() {
    let rule = "allow = [{ from = [\"192.0.2.1\"], names = [\"home.arpa\"], types = [\"*\"] }]";
    let text = format!(
        "{HEAD}update = {{\n  {rule}, # lan\n  aging = {{ refresh_interval = \"3d\" }},\n}}\n"
    );
    assert_eq!(
        unset(&text, "update.aging").unwrap(),
        format!("{HEAD}update = {{\n  {rule}, # lan\n}}\n")
    );
}
