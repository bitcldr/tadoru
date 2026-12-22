//! The arrays of tables inside a table: `[[zones.transfer.allow]]` of `server.toml` and
//! `[[transfer.allow]]` of `zone.toml`.

use std::path::Path;

use crate::edit::{Edit, edit_text};
use crate::error::ConfigError;

const SERVER: &str = "server.toml";
const ZONE: &str = "zones/home/zone.toml";

/// The text of the file `file` after a `Set` of `setting` to `value`, or an `Unset` of it.
fn edit(file: &str, text: &str, setting: &str, value: Option<&str>) -> Result<String, ConfigError> {
    let path = Path::new(file);
    let edit = match value {
        Some(value) => Edit::Set {
            path,
            setting,
            value,
        },
        None => Edit::Unset { path, setting },
    };
    edit_text(&Path::new("/c").join(file), text, &edit)
}

fn server(text: &str, value: Option<&str>) -> String {
    edit(SERVER, text, "zones.transfer.allow", value).unwrap()
}

fn zone(text: &str, value: Option<&str>) -> String {
    edit(ZONE, text, "transfer.allow", value).unwrap()
}

/// The rules that a checked `server.toml` gives every zone with none of its own.
fn server_rules(text: &str) -> zone::TransferRules {
    let raw = toml::from_str::<crate::raw::Server>(text).unwrap();
    let checked = crate::Server::validate(raw, Path::new("server.toml")).unwrap();
    checked.zone_defaults().transfer().clone()
}

/// The rules of a checked `zone.toml`: `None` where the zone takes those of `[zones]`, and an
/// empty list where it is closed.
fn zone_rules(text: &str) -> Option<zone::TransferRules> {
    let file = Path::new("zone.toml");
    let raw = toml::from_str::<crate::raw::Zone>(text).unwrap();
    let meta = crate::zones::validate_meta(&raw, file).unwrap();
    crate::zones::overrides_of(&raw, &meta, file)
        .unwrap()
        .transfer()
        .cloned()
}

const TWO: &str = r#"[{ from = ["192.0.2.53"] }, { from = ["198.51.100.0/28", "2001:db8::53"] }]"#;
const ONE: &str = r#"[{ from = ["203.0.113.7"] }]"#;
const TWO_BLOCKS: &str = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n\
                          [[zones.transfer.allow]]\nfrom = [\"198.51.100.0/28\", \"2001:db8::53\"]\n";

/// The blocks go after every key of `[zones]`, wherever `[zones]` stands in the file: in the
/// middle, with a table after it, last, and not at all. Every other value reads back as it was.
#[test]
fn the_rules_of_zones_go_after_every_key_of_zones() {
    let middle = "max_retries = 4\n\n[zones]\ndefault_ttl = 600 # mine\n\n# the router\n\
                  [[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n";
    let written = server(middle, Some(TWO));
    assert_eq!(written, format!("{middle}\n{TWO_BLOCKS}"));
    assert_eq!(server_rules(&written).rules().len(), 2);
    let checked = |text: &str| {
        let raw = toml::from_str::<crate::raw::Server>(text).unwrap();
        crate::Server::validate(raw, Path::new("server.toml")).unwrap()
    };
    assert_eq!(checked(&written).forwards(), checked(middle).forwards());
    assert_eq!(
        checked(&written).zone_defaults().default_ttl(),
        checked(middle).zone_defaults().default_ttl()
    );

    let last = "max_retries = 4\n\n[zones]\ndefault_ttl = 600\n";
    assert_eq!(server(last, Some(TWO)), format!("{last}\n{TWO_BLOCKS}"));
    let none = "max_retries = 4\n";
    assert_eq!(server(none, Some(TWO)), format!("{none}\n{TWO_BLOCKS}"));
    assert_eq!(server("", Some(TWO)), TWO_BLOCKS);
}

/// `[zones]` made by dotted keys takes the blocks below it, as TOML lets a header name a table
/// under a table that dotted keys made, and the keys read back as they were.
#[test]
fn the_rules_of_zones_written_as_dotted_keys() {
    let dotted = "zones.default_ttl = 600\nmax_retries = 4\n";
    let written = server(dotted, Some(ONE));
    assert_eq!(
        written,
        format!("{dotted}\n[[zones.transfer.allow]]\nfrom = [\"203.0.113.7\"]\n")
    );
    assert_eq!(server_rules(&written).rules().len(), 1);
}

/// The blocks keep the comments above each by place, lose those inside, and stay in front of a
/// table that follows them. An equal list keeps the text byte for byte, and so does a list that
/// spells the same networks another way.
#[test]
fn the_rules_of_zones_keep_the_comments_above_each_block() {
    let text = "[zones]\ndefault_ttl = 600\n\n# the first secondary\n[[zones.transfer.allow]]\n\
                from = [\"192.0.2.53\"]\n\n# the second\n[[zones.transfer.allow]]\n\
                # inside\nfrom = [\"198.51.100.0/28\"]\n\n[[forward]]\nsuffix = \"lan\"\n\
                to = [\"192.168.1.1\"]\n";
    assert_eq!(
        server(
            text,
            Some(r#"[{ from = ["192.0.2.54"] }, { from = ["198.51.100.16/28"] }]"#)
        ),
        "[zones]\ndefault_ttl = 600\n\n# the first secondary\n[[zones.transfer.allow]]\n\
         from = [\"192.0.2.54\"]\n\n# the second\n[[zones.transfer.allow]]\n\
         from = [\"198.51.100.16/28\"]\n\n[[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n"
    );
    assert_eq!(
        server(text, Some(ONE)),
        "[zones]\ndefault_ttl = 600\n\n# the first secondary\n[[zones.transfer.allow]]\n\
         from = [\"203.0.113.7\"]\n\n[[forward]]\nsuffix = \"lan\"\nto = [\"192.168.1.1\"]\n"
    );
    let same = r#"[{ from = ["192.0.2.53/32"] }, { from = ["198.51.100.0/28"] }]"#;
    assert_eq!(server(text, Some(same)), text);
    // An empty list and an `Unset` take every block out of `server.toml`, where no rule is the
    // default, and keep the comments above the first.
    for value in [Some("[]"), None] {
        assert_eq!(
            server(text, value),
            "[zones]\ndefault_ttl = 600\n\n# the first secondary\n\n[[forward]]\n\
             suffix = \"lan\"\nto = [\"192.168.1.1\"]\n",
            "{value:?}"
        );
    }
}

/// The setting is read as a key path, so a quoted part names the same array, and a key that a
/// rule does not take is refused by its place.
#[test]
fn the_rules_are_named_by_a_key_path() {
    let written = edit(SERVER, "", "\"zones\".transfer.allow", Some(ONE)).unwrap();
    assert_eq!(
        written,
        "[[zones.transfer.allow]]\nfrom = [\"203.0.113.7\"]\n"
    );
    let refused = edit(
        SERVER,
        "",
        "zones.transfer.allow",
        Some(r#"[{ note = "k" }]"#),
    )
    .unwrap_err()
    .to_string();
    // The key is part of a setting of transfers over TLS, so the words repeat no key.
    assert!(
        refused.contains(&format!(
            "zones.transfer.allow[0]: {}",
            crate::xot_input::WORDS
        )),
        "{refused}"
    );
    // `key` is a key of a rule, so the blocks take it.
    let keyed = edit(
        SERVER,
        "",
        "zones.transfer.allow",
        Some(r#"[{ key = ["xfr.example"] }]"#),
    )
    .unwrap();
    assert_eq!(keyed, "[[zones.transfer.allow]]\nkey = [\"xfr.example\"]\n");
    // The table that holds the rules is a table, and is not put back whole.
    assert!(edit(ZONE, "name = \"home.arpa\"\n[transfer]\n", "transfer", None).is_err());
}

/// `[zones.transfer]` with `allow = []` takes the blocks in place of the line, where an inline
/// `forward = []` at the top of the file stays refused, as before.
#[test]
fn an_empty_inline_list_under_a_table_gives_way_to_the_blocks() {
    let text = "[zones]\ndefault_ttl = 600\n\n[zones.transfer]\nallow = []\n";
    assert_eq!(
        server(text, Some(ONE)),
        "[zones]\ndefault_ttl = 600\n\n[zones.transfer]\n\n[[zones.transfer.allow]]\n\
         from = [\"203.0.113.7\"]\n"
    );
    let refused = edit(
        SERVER,
        "forward = []\n",
        "forward",
        Some(r#"[{ suffix = "lan", to = ["192.168.1.1"] }]"#),
    )
    .unwrap_err()
    .to_string();
    assert!(refused.contains("Send the whole file"), "{refused}");
}

/// The rules under an inline table are not replaced: the file is sent whole. A list of inline
/// tables under a `[transfer]` header gives way to the blocks, as an empty one does.
#[test]
fn rules_written_inline_are_not_replaced() {
    let refused = edit(
        ZONE,
        "name = \"home.arpa\"\ntransfer = { allow = [] }\n",
        "transfer.allow",
        Some(ONE),
    )
    .unwrap_err()
    .to_string();
    assert!(refused.contains("Send the whole file"), "{refused}");
    let inline = "name = \"home.arpa\"\n[transfer]\nallow = [{ from = [\"192.0.2.53\"] }]\n";
    assert_eq!(
        edit(ZONE, inline, "transfer.allow", Some(ONE)).unwrap(),
        "name = \"home.arpa\"\n[transfer]\n\n[[transfer.allow]]\nfrom = [\"203.0.113.7\"]\n"
    );
}

const NAME: &str = "name = \"home.arpa\"\n";

/// Each state of `[transfer]` in `zone.toml` under a list of rules, an empty list and an `Unset`.
/// Rules write blocks. An empty list closes the zone: it keeps a `[transfer]` table,
/// and writes one where the file holds no header of it. An `Unset` takes the table out, so the
/// zone takes the rules of `[zones]`.
#[test]
fn each_state_of_the_rules_of_a_zone() {
    let one = "[[transfer.allow]]\nfrom = [\"203.0.113.7\"]\n";
    let closed = Some(zone::TransferRules::default());
    // No `[transfer]`: the zone takes the rules of `[zones]`.
    assert_eq!(zone(NAME, Some(ONE)), format!("{NAME}\n{one}"));
    assert_eq!(zone(NAME, Some("[]")), format!("{NAME}\n[transfer]\n"));
    assert_eq!(zone_rules(&zone(NAME, Some("[]"))), closed);
    assert_eq!(zone(NAME, None), NAME);

    // `[transfer]` alone: the zone is closed.
    let alone = format!("{NAME}\n# closed for now\n[transfer]\n");
    assert_eq!(zone(&alone, Some(ONE)), format!("{alone}\n{one}"));
    assert_eq!(zone(&alone, Some("[]")), alone);
    assert_eq!(zone(&alone, None), format!("{NAME}\n# closed for now\n"));
    assert_eq!(zone_rules(&zone(&alone, None)), None);

    // `allow = []`: the zone is closed, and the line gives way to the blocks.
    let empty = format!("{NAME}\n[transfer]\nallow = [] # nobody\n");
    assert_eq!(
        zone(&empty, Some(ONE)),
        format!("{NAME}\n[transfer]\n\n{one}")
    );
    assert_eq!(zone(&empty, Some("[]")), empty);
    assert_eq!(zone(&empty, None), format!("{NAME}\n"));
    assert_eq!(zone_rules(&zone(&empty, None)), None);

    // A dotted `transfer.allow = []` at the top: the same.
    let dotted = format!("{NAME}transfer.allow = []\nenabled = true\n");
    assert_eq!(zone(&dotted, Some("[]")), dotted);
    assert_eq!(zone(&dotted, None), format!("{NAME}enabled = true\n"));

    // Blocks, with no header of `[transfer]`.
    let blocks = format!(
        "{NAME}\n# the secondary\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n\
         [[transfer.allow]]\nfrom = [\"198.51.100.0/28\"]\n"
    );
    assert_eq!(
        zone(&blocks, Some(ONE)),
        format!("{NAME}\n# the secondary\n{one}")
    );
    assert_eq!(
        zone(&blocks, Some("[]")),
        format!("{NAME}\n# the secondary\n[transfer]\n")
    );
    assert_eq!(zone_rules(&zone(&blocks, Some("[]"))), closed);
    assert_eq!(zone(&blocks, None), format!("{NAME}\n# the secondary\n"));
    assert_eq!(zone_rules(&zone(&blocks, None)), None);

    // Blocks under a header of `[transfer]`, which an `Unset` takes out with them, and the
    // comments above both stay.
    let headed = format!(
        "{NAME}\n# who copies the zone\n[transfer]\n\n# the secondary\n[[transfer.allow]]\n\
         from = [\"192.0.2.53\"]\n"
    );
    assert_eq!(
        zone(&headed, Some("[]")),
        format!("{NAME}\n# who copies the zone\n[transfer]\n\n# the secondary\n")
    );
    assert_eq!(zone_rules(&zone(&headed, Some("[]"))), closed);
    assert_eq!(
        zone(&headed, None),
        format!("{NAME}\n# who copies the zone\n\n# the secondary\n")
    );
    assert_eq!(zone_rules(&zone(&headed, None)), None);
}

/// An equal list keeps the text of `zone.toml` byte for byte. No table and a table with no rule
/// are not equal, so an empty list over no table writes one.
#[test]
fn an_equal_list_keeps_the_text_of_a_zone() {
    let blocks = format!("{NAME}\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n");
    assert_eq!(
        zone(&blocks, Some(r#"[{ from = ["192.0.2.53/32"] }]"#)),
        blocks
    );
    assert_ne!(zone(NAME, Some("[]")), NAME);
}

/// A file of CRLF gets CRLF, the header that an empty list writes included.
#[test]
fn the_rules_of_a_zone_keep_crlf() {
    let text = "name = \"home.arpa\"\r\nenabled = true\r\n";
    assert_eq!(
        zone(text, Some(ONE)),
        "name = \"home.arpa\"\r\nenabled = true\r\n\r\n[[transfer.allow]]\r\n\
         from = [\"203.0.113.7\"]\r\n"
    );
    assert_eq!(
        zone(text, Some("[]")),
        "name = \"home.arpa\"\r\nenabled = true\r\n\r\n[transfer]\r\n"
    );
}

/// A stub zone takes no rules: an empty list writes `[transfer]`, which the check of the file
/// refuses with the message of a key of a primary, and an `Unset` changes nothing.
#[test]
fn a_stub_zone_refuses_an_empty_list() {
    let stub = "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
    let written = zone(stub, Some("[]"));
    assert_eq!(written, format!("{stub}\n[transfer]\n"));
    let refused = crate::check_file(Path::new(crate::zones::META), &written).unwrap_err();
    assert_eq!(refused.setting.as_deref(), Some("transfer"), "{refused}");
    assert!(
        refused.to_string().contains("a key of a primary zone"),
        "{refused}"
    );
    assert_eq!(zone(stub, None), stub);
}

/// A byte order mark at the start stays where an `Unset` takes out the header of the first line.
#[test]
fn a_byte_order_mark_stays_before_a_header_taken_out() {
    let text = "\u{feff}[transfer]\nallow = []\n";
    assert_eq!(zone(text, None), "\u{feff}");
    // The blank line between the header and the block stays, as the lines above a first block do.
    let text = "\u{feff}[transfer]\n\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    assert_eq!(zone(text, None), "\u{feff}\n");
}

/// New blocks go at the end of the file, below a table that follows `[transfer]`, and not under
/// the header of `[transfer]`.
#[test]
fn new_blocks_go_at_the_end_below_a_table_after_the_header() {
    let text = format!("{NAME}\n[transfer]\n\n[update]\nallow = []\n");
    let written = zone(&text, Some(ONE));
    assert_eq!(
        written,
        format!("{text}\n[[transfer.allow]]\nfrom = [\"203.0.113.7\"]\n")
    );
    assert_eq!(
        zone_rules(&written).map(|rules| rules.rules().len()),
        Some(1)
    );
}

/// A dotted `transfer.allow = []` gives way to the blocks of a list of rules.
#[test]
fn a_dotted_empty_list_gives_way_to_rules() {
    let dotted = format!("{NAME}transfer.allow = []\nenabled = true\n");
    let written = zone(&dotted, Some(ONE));
    assert_eq!(
        written,
        format!("{NAME}enabled = true\n\n[[transfer.allow]]\nfrom = [\"203.0.113.7\"]\n")
    );
    assert_eq!(
        zone_rules(&written).map(|rules| rules.rules().len()),
        Some(1)
    );
}

/// An `Unset` takes the header of `[transfer]` and its `allow = []` out of a file of CRLF, and
/// keeps CRLF in the rest.
#[test]
fn an_unset_takes_the_header_out_of_a_crlf_file() {
    let text = "name = \"home.arpa\"\r\n\r\n# closed\r\n[transfer]\r\nallow = []\r\n\r\nenabled_note = 1\r\n";
    // A key below `allow` belongs to `[transfer]`, so the file is refused rather than moved.
    assert!(edit(ZONE, text, "transfer.allow", None).is_err());
    let text = "name = \"home.arpa\"\r\n\r\n# closed\r\n[transfer]\r\nallow = []\r\n";
    assert_eq!(zone(text, None), "name = \"home.arpa\"\r\n\r\n# closed\r\n");
}

/// In `server.toml`, an `Unset` takes the blocks out and leaves a header of `[zones.transfer]`,
/// which holds no rule, the default.
#[test]
fn an_unset_of_the_rules_of_zones_keeps_a_header_of_its_table() {
    let text = "[zones]\ndefault_ttl = 600\n\n[zones.transfer]\n\n[[zones.transfer.allow]]\n\
                from = [\"192.0.2.53\"]\n";
    let written = server(text, None);
    assert_eq!(written, "[zones]\ndefault_ttl = 600\n\n[zones.transfer]\n");
    assert!(server_rules(&written).rules().is_empty());
}

/// A list on one line under `[transfer]` whose rules name `encrypted` and `client_certificate`
/// gives way to blocks that keep both keys of each rule, and the same list sent back keeps the
/// text. Break: a block that leaves out every key with a default, so `encrypted = true` goes.
/// Control: the check of the file reads the conditions of each rule.
#[test]
fn an_inline_list_keeps_the_conditions_of_each_rule() {
    let pin = dns_proto::KeyPin::new([7; 32]).to_string();
    let rule = |from: &str| {
        format!("{{ from = [\"{from}\"], encrypted = true, client_certificate = [\"{pin}\"] }}")
    };
    let text = format!(
        "name = \"home.arpa\"\n[transfer]\nallow = [{}, {}]\n",
        rule("192.0.2.53"),
        rule("198.51.100.7")
    );
    let same = format!("[{}, {}]", rule("192.0.2.53"), rule("198.51.100.7"));
    assert_eq!(zone(&text, Some(&same)), text);
    let changed = zone(
        &text,
        Some(&format!(
            "[{}, {}]",
            rule("192.0.2.54"),
            rule("198.51.100.7")
        )),
    );
    assert!(!changed.contains("allow = ["), "{changed}");
    assert_eq!(
        changed.matches("[[transfer.allow]]").count(),
        2,
        "{changed}"
    );
    assert_eq!(changed.matches("encrypted = true").count(), 2, "{changed}");
    assert_eq!(
        changed
            .matches(&format!("client_certificate = [\"{pin}\"]"))
            .count(),
        2,
        "{changed}"
    );
    crate::check_file(Path::new(ZONE), &changed).unwrap();
}

/// The editor repeats no part of a value of a setting of transfers over TLS: a scalar list of
/// rules, a key of a rule that the block refuses, a `member` or `group` that is no table, and a
/// value that does not read or holds two values. Control: the same refusals outside those settings
/// keep their words, with the value in them. Break: `{value}` left in `blocks_in_text`, or
/// `{key:?}`, or the value in `entries_of` of `profiles.rs`, or in `set_in_text`.
#[test]
fn the_editor_gives_fixed_words_for_xot() {
    const S: &str = "tadoru-sentinel-t48c";
    let base = "name = \"home.arpa\"\nkind = \"secondary_catalog\"\n";
    let refused = |file: &str, setting: &str, value: &str| {
        let error = edit(file, base, setting, Some(value)).expect_err(value);
        assert!(!error.to_string().contains(S), "{error}");
        error
    };
    for (file, setting, value, place, words) in [
        (
            SERVER,
            "zones.transfer.allow",
            format!("\"{S}\""),
            "zones.transfer.allow",
            true,
        ),
        (
            ZONE,
            "transfer.allow",
            format!("\"{S}\""),
            "transfer.allow",
            true,
        ),
        (
            ZONE,
            "transfer.allow",
            format!("[{{ {S} = 1 }}]"),
            "transfer.allow[0]",
            true,
        ),
        (
            SERVER,
            "zones.transfer.allow",
            format!("[{{ {S} = 1 }}]"),
            "zones.transfer.allow[0]",
            true,
        ),
        (ZONE, "member", format!("\"{S}\""), "member", false),
        (ZONE, "group", format!("\"{S}\""), "group", false),
        (
            ZONE,
            "primary_pins",
            format!("[\"{S}\"]\nx = 1"),
            "primary_pins",
            true,
        ),
        (
            ZONE,
            "primary_pins",
            format!("[\"{S}"),
            "primary_pins",
            true,
        ),
        (
            ZONE,
            "zonemd",
            format!("\"{S}\"\nprimary_pins = 1"),
            "zonemd",
            true,
        ),
    ] {
        let error = refused(file, setting, &value);
        assert_eq!(error.setting.as_deref(), Some(place), "{value}");
        if words {
            assert_eq!(error.problem, crate::xot_input::WORDS, "{value}");
        }
    }
    // The scope: the words of a list and of a value outside the settings of transfers stay.
    for (setting, value) in [
        ("forward", format!("\"{S}\"")),
        ("forward", format!("[{{ {S} = 1 }}]")),
        ("max_retries", format!("\"{S}\"\nx = 1")),
        ("max_retries", format!("\"{S}")),
    ] {
        let error = edit(SERVER, "max_retries = 3\n", setting, Some(&value)).expect_err(&value);
        assert!(error.problem.contains(S), "{error}");
    }
}

/// Each refusal of the edit of a setting of transfers over TLS has fixed words at its place, also
/// where the setting has more parts than any file, does not read, or holds a quoted key that reads
/// as a key with an index: the editor copied the raw setting into the refusal, and from there into
/// the row of the ledger. A setting past 64 bytes and three parts that does not read shows as one
/// that does not read, so an index that the caller wrote in it does not show. Controls: a deep
/// setting of another key keeps its number of parts and the start of its name, and a file whose
/// text does not read keeps the refusal of its content. Breaks: `too_deep` with the raw setting
/// and no choke in `edit_text`, and `withheld` that keeps the place of `too_deep`.
#[test]
fn every_refusal_of_an_edit_of_xot_names_its_place_alone() {
    const S: &str = "tadoru-sentinel-t50a";
    let base = "name = \"home.arpa\"\nkind = \"secondary_catalog\"\n";
    for (file, setting, value, place) in [
        (
            SERVER,
            format!("zones.transfer.allow.x.{S}"),
            Some("1"),
            Some("zones.transfer.allow"),
        ),
        (
            ZONE,
            format!("transfer.allow.{S}.x"),
            None,
            Some("transfer.allow"),
        ),
        (
            ZONE,
            format!("'transfer'.{S}.x.y"),
            Some("1"),
            Some("transfer"),
        ),
        (
            ZONE,
            String::from("member.'zones[123]'.transfer.x"),
            Some("1"),
            Some("member"),
        ),
        (
            ZONE,
            format!("transfer.allow.'{S}"),
            Some("1"),
            Some(crate::xot_input::UNREAD),
        ),
        // Past 64 bytes and three parts, so the editor names the start of the raw setting, with
        // the index that the caller wrote in it.
        (
            SERVER,
            format!("zones.transfer.allow[98765].{}{S}", "x.".repeat(40)),
            Some("1"),
            Some(crate::xot_input::UNREAD),
        ),
        (
            ZONE,
            format!("transfer.allow[98765].{}{S}", "x.".repeat(40)),
            None,
            Some(crate::xot_input::UNREAD),
        ),
        (
            SERVER,
            format!("zones.transfer.allow.{}.{S}", "x".repeat(80)),
            Some("1"),
            Some("zones.transfer.allow"),
        ),
    ] {
        let error = edit(file, base, &setting, value).expect_err(&setting);
        assert_eq!(error.setting.as_deref(), place, "{setting}");
        assert_eq!(error.problem, crate::xot_input::EDIT_WORDS, "{setting}");
        assert!(!error.to_string().contains(S), "{error}");
        assert!(!error.to_string().contains("123"), "{error}");
        assert!(!error.to_string().contains("98765"), "{error}");
    }
    let error = edit(SERVER, base, &format!("a.b.c.{S}"), Some("1")).unwrap_err();
    assert!(error.problem.contains("has 4 parts"), "{error}");
    assert!(error.to_string().contains(S), "{error}");
    // A file whose own text does not read keeps the refusal of its content, which holds nothing
    // of the edit.
    let error = edit(
        ZONE,
        "name = \n",
        "primary_pins",
        Some(&format!("[\"{S}\"]")),
    )
    .unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("content"), "{error}");
    assert!(error.problem.contains("TOML parse error"), "{error}");
    assert!(!error.to_string().contains(S), "{error}");
}
