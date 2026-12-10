//! The key `zonemd` of a secondary in `zone.toml` and of `[zones]` in `server.toml`: each value,
//! the default, the key of a zone in place of the key of the table, and the refusal on the kinds
//! that take no copy.

use super::*;
use crate::zone_defaults::ZoneDefaults;

const SECONDARY_TEXT: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";

/// `zone.toml` of `corp.example` of the kind `kind` with these lines after it, checked.
fn of_kind(kind: &str, lines: &str) -> Result<ZoneMeta, ConfigError> {
    let text = format!("name = \"corp.example\"\nkind = {kind:?}\n{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The `[zones]` table of `lines`, checked.
fn table(lines: &str) -> Result<ZoneDefaults, ConfigError> {
    #[derive(serde::Deserialize)]
    struct File {
        zones: Option<raw::ZoneDefaults>,
    }
    let file: File = toml::from_str(&format!("[zones]\n{lines}")).expect("a table that parses");
    ZoneDefaults::validate(file.zones, Path::new("server.toml"))
}

/// The `zonemd` in force of the secondary whose `zone.toml` adds `lines`, in a set whose `[zones]`
/// holds `zones`.
fn in_force(lines: &str, zones: &str) -> ZonemdPolicy {
    found(lines, zones).zonemd()
}

/// The secondary whose `zone.toml` adds `lines`, as the set whose `[zones]` holds `zones` gives it.
fn found(lines: &str, zones: &str) -> SecondaryZone {
    let files = [(
        format!("{DIR}/corp/{META}"),
        format!("{SECONDARY_TEXT}{lines}"),
    )];
    let mut parts = BTreeMap::new();
    for (path, text) in &files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    let defaults = table(zones).expect("a table that checks");
    let found = secondaries_in(Path::new(""), &parts, &defaults).expect("the secondaries");
    let [secondary] = found.as_slice() else {
        panic!("one secondary, and the set gives {found:?}");
    };
    secondary.clone()
}

/// The value that `zone.toml` writes, as the secondary reads it.
fn written(lines: &str) -> Option<ZonemdPolicy> {
    let meta = of_kind(
        "secondary",
        &format!("primaries = [\"10.0.0.53\"]\n{lines}"),
    )
    .expect("a secondary");
    let ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a secondary read as {:?}", meta.kind());
    };
    secondary.written_zonemd()
}

/// Each word of a secondary reads as its value, and a secondary that writes none takes `verify`,
/// the default of `[zones]`. Break: `require` read as `verify`, or a default of `off`.
#[test]
fn each_value_of_a_secondary_reads_and_the_default_is_verify() {
    for (word, value) in [
        ("off", ZonemdPolicy::Off),
        ("verify", ZonemdPolicy::Verify),
        ("require", ZonemdPolicy::Require),
    ] {
        let line = format!("zonemd = {word:?}\n");
        assert_eq!(written(&line), Some(value), "{word}");
        assert_eq!(in_force(&line, ""), value, "{word}");
        assert_eq!(value.as_str(), word);
    }
    assert_eq!(written(""), None);
    assert_eq!(in_force("", ""), ZonemdPolicy::Verify);
    assert_eq!(
        ZoneDefaults::default().zonemd(),
        ZonemdPolicy::Verify,
        "the table that a server.toml with no [zones] holds"
    );
}

/// A word that is not one of the three, in another case, empty, or with a space, is refused on a
/// secondary and in `[zones]`, each naming its setting and the three words. Break: the words read
/// with no care for case.
#[test]
fn a_word_that_is_not_a_value_is_refused() {
    for word in ["Verify", "REQUIRE", "", "on", "verify ", "strict"] {
        let line = format!("zonemd = {word:?}\n");
        let refused =
            of_kind("secondary", &format!("primaries = [\"10.0.0.53\"]\n{line}")).expect_err(word);
        assert_eq!(refused.setting.as_deref(), Some("zonemd"), "{word:?}");
        let said = refused.to_string();
        assert!(
            said.contains(&format!(
                "is {word:?}, and the values are off, verify, require"
            )),
            "{said}"
        );
        let refused = table(&line).expect_err(word);
        assert_eq!(refused.setting.as_deref(), Some("zones.zonemd"), "{word:?}");
        assert!(
            refused.to_string().contains("off, verify, require"),
            "{refused}"
        );
    }
    // A value of another type does not read as the key.
    let parsed: Result<raw::Zone, _> = toml::from_str(&format!("{SECONDARY_TEXT}zonemd = true\n"));
    let refused = parsed.expect_err("a flag for the key");
    assert!(refused.to_string().contains("zonemd"), "{refused}");
}

/// `[zones]` reads each word, takes `verify` where it writes none, and the table that `GET
/// /api/server` writes holds the word and reads back the same. Break: the word of the table left
/// out of the table written back.
#[test]
fn each_value_of_zones_reads_and_writes_back() {
    for (word, value) in [
        ("off", ZonemdPolicy::Off),
        ("verify", ZonemdPolicy::Verify),
        ("require", ZonemdPolicy::Require),
    ] {
        let read = table(&format!("zonemd = {word:?}\n")).expect(word);
        assert_eq!(read.zonemd(), value, "{word}");
        let back = raw::ZoneDefaults::from(&read);
        assert_eq!(back.zonemd.as_deref(), Some(word));
        let again = ZoneDefaults::validate(Some(back), Path::new("server.toml")).expect(word);
        assert_eq!(again, read, "{word}");
    }
    let none = table("").expect("a table with no key");
    assert_eq!(none.zonemd(), ZonemdPolicy::Verify);
    assert_eq!(
        raw::ZoneDefaults::from(&none).zonemd.as_deref(),
        Some("verify")
    );
    // Two tables that differ in the key alone are not the same table.
    assert_ne!(
        table("zonemd = \"off\"\n").expect("off"),
        table("zonemd = \"require\"\n").expect("require")
    );
}

/// The key of a zone takes the place of the key of `[zones]`, for each value of each, and a zone
/// that writes none takes the key of the table. Break: the table read in place of the zone, or
/// the default in place of the table.
#[test]
fn the_key_of_a_zone_replaces_the_key_of_zones() {
    use ZonemdPolicy::{Off, Require, Verify};
    // (the key of `[zones]`, the key of `zone.toml`, the value in force), written out by hand.
    let cases = [
        ("", "", Verify),
        ("", "off", Off),
        ("", "verify", Verify),
        ("", "require", Require),
        ("off", "", Off),
        ("off", "off", Off),
        ("off", "verify", Verify),
        ("off", "require", Require),
        ("verify", "", Verify),
        ("verify", "off", Off),
        ("verify", "verify", Verify),
        ("verify", "require", Require),
        ("require", "", Require),
        ("require", "off", Off),
        ("require", "verify", Verify),
        ("require", "require", Require),
    ];
    let line = |word: &str| match word {
        "" => String::new(),
        word => format!("zonemd = {word:?}\n"),
    };
    for (zones, zone, expected) in cases {
        assert_eq!(
            in_force(&line(zone), &line(zones)),
            expected,
            "[zones] {zones:?}, zone.toml {zone:?}"
        );
    }
    // The same through the secondary that `zone.toml` reads, beside a table.
    let meta = of_kind(
        "secondary",
        "primaries = [\"10.0.0.53\"]\nzonemd = \"off\"\n",
    )
    .expect("a secondary");
    assert!(
        matches!(meta.kind(), ZoneKind::Secondary(_)),
        "not a secondary"
    );
    let copy = meta.kind().copy().expect("the keys of a copy");
    let require = table("zonemd = \"require\"\n").expect("a table");
    assert_eq!(copy.zonemd(&require), Off);
    let plain = of_kind("secondary", "primaries = [\"10.0.0.53\"]\n").expect("a secondary");
    let plain = plain.kind().copy().expect("the keys of a copy");
    assert_eq!(plain.zonemd(&require), Require);
}

/// A primary, a stub of either source and a catalog zone refuse the key, with the words of a key
/// of a secondary and the word of their own kind, whatever its value, a word that is not a value
/// too. A catalog zone copies nothing: the server builds it. Break: drop `zonemd` from the keys
/// that `refuse_secondary_keys` refuses, or the call of a kind.
#[test]
fn a_primary_a_stub_and_a_catalog_zone_refuse_the_key() {
    let kinds = [
        ("primary", "", "\"primary\""),
        ("stub", "", "\"stub\""),
        ("stub", "primaries = [\"10.0.0.53\"]\n", "\"stub\""),
    ];
    for word in ["off", "verify", "require", "maybe"] {
        let line = format!("zonemd = {word:?}\n");
        for (kind, lines, named) in kinds {
            let refused = of_kind(kind, &format!("{lines}{line}")).expect_err(kind);
            assert_eq!(refused.setting.as_deref(), Some("zonemd"), "{kind} {word}");
            let said = refused.to_string();
            assert!(
                said.contains(&format!(
                    "is a key of a secondary zone, and this zone is {named}. Delete it, or set \
                     kind = \"secondary\""
                )),
                "{kind} {word}: {said}"
            );
            // The control: the same zone without the key.
            of_kind(kind, lines).expect(kind);
        }
        let catalog = format!("name = \"catalog.invalid\"\nkind = \"catalog\"\n{line}");
        let raw: raw::Zone = toml::from_str(&catalog).expect("parses");
        let refused = validate_meta(&raw, Path::new(META)).expect_err("a catalog zone");
        assert_eq!(refused.setting.as_deref(), Some("zonemd"), "catalog {word}");
        assert!(
            refused
                .to_string()
                .contains("is a key of a secondary zone, and this zone is \"catalog\""),
            "{refused}"
        );
        let raw: raw::Zone =
            toml::from_str("name = \"catalog.invalid\"\nkind = \"catalog\"\n").expect("parses");
        validate_meta(&raw, Path::new(META)).expect("the catalog zone without the key");
    }
}

/// A local root always verifies ZONEMD, so a `zone.toml` of a local root that names the key is
/// refused, naming it, whatever its value, and a local root on a name that is not the root is
/// refused by its name. The root on a secondary is still refused by its name. So no local root
/// takes a `zonemd` of its own. Break: the key let through on a local root.
#[test]
fn no_local_root_takes_the_key() {
    for value in ["off", "verify", "require"] {
        let text = format!("name = \".\"\nkind = \"local_root\"\nzonemd = {value:?}\n");
        let raw: raw::Zone = toml::from_str(&text).expect("parses");
        let refused = validate_meta(&raw, Path::new(META)).expect_err("the key");
        assert_eq!(refused.setting.as_deref(), Some("zonemd"), "{refused}");
        assert!(
            refused
                .to_string()
                .contains("a local root always verifies ZONEMD"),
            "{refused}"
        );
    }
    let text = "name = \"root.example\"\nkind = \"local_root\"\nzonemd = \"off\"\n";
    let raw: raw::Zone = toml::from_str(text).expect("parses");
    let refused = validate_meta(&raw, Path::new(META)).expect_err("not the root");
    assert_eq!(refused.setting.as_deref(), Some("name"), "{refused}");
    let text =
        "name = \".\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\nzonemd = \"off\"\n";
    let raw: raw::Zone = toml::from_str(text).expect("parses");
    let refused = validate_meta(&raw, Path::new(META)).expect_err("the root as a secondary");
    assert_eq!(refused.setting.as_deref(), Some("name"), "{refused}");
}

/// The value of a secondary is checked after its kind and its primaries, so a secondary with no
/// primaries and a word that is not a value names `primaries` first, and a secondary whose key of
/// a primary is wrong names that key. Break: the key read before the refusal of the keys of a
/// primary.
#[test]
fn the_key_is_checked_after_the_keys_of_the_kind() {
    let refused = of_kind("secondary", "zonemd = \"maybe\"\n").expect_err("no primaries");
    assert_eq!(refused.setting.as_deref(), Some("primaries"));
    let refused = of_kind(
        "secondary",
        "primaries = [\"10.0.0.53\"]\nserial = \"date\"\nzonemd = \"maybe\"\n",
    )
    .expect_err("a key of a primary");
    assert_eq!(refused.setting.as_deref(), Some("serial"));
}

/// The secondary of a set keeps the `zonemd` that its `zone.toml` writes beside the value in
/// force: `None` where the file writes none, under a `[zones]` that writes `require` too, and the
/// word of the file where it writes one, also where it is the word of the table. The read of a
/// zone in the API shows it. Break: the value in force kept as the written one.
#[test]
fn a_secondary_of_a_set_keeps_the_value_that_its_file_writes() {
    let table = "zonemd = \"require\"\n";
    let none = found("", table);
    assert_eq!(none.zonemd(), ZonemdPolicy::Require);
    assert_eq!(none.written_zonemd(), None);
    let same = found("zonemd = \"require\"\n", table);
    assert_eq!(same.zonemd(), ZonemdPolicy::Require);
    assert_eq!(same.written_zonemd(), Some(ZonemdPolicy::Require));
    let own = found("zonemd = \"off\"\n", table);
    assert_eq!(own.zonemd(), ZonemdPolicy::Off);
    assert_eq!(own.written_zonemd(), Some(ZonemdPolicy::Off));
}
