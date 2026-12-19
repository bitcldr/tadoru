//! `primary_key`, the TSIG key of the primaries of a secondary: the kinds that refuse it, its read
//! in lower case, the zone of the set that carries it beside its primaries, a member that keeps
//! its own key with the primaries of its catalog, and the warning of a key that the set does not
//! hold. The refusals come first, each beside its control.

use std::path::PathBuf;

use dns_proto::Name;
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::*;
use crate::transfer::{TransferWarning, key_warnings};

/// A secondary of one primary.
const SECONDARY: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";

/// The smallest secondary catalog zone, at the id `catalog`, whose primary is 10.0.0.4.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n";

/// A member of `catalog` with no primaries of its own, at an apex of mixed case.
const MEMBER: &str = "name = \"Shop.PARTNER.example\"\nkind = \"secondary\"\n\
                      member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The check of `text` as the `zone.toml` of `home`, as `tadoru config validate` runs it.
fn check(text: &str) -> Result<(), ConfigError> {
    crate::check_file(Path::new("zones/home/zone.toml"), text)
}

/// The setting and the words of the refusal of `text`.
fn refused(text: &str) -> (Option<String>, String) {
    let error = check(text).expect_err(text);
    (error.setting.clone(), error.to_string())
}

/// The set of the `zone.toml` files `files`, each `(id, text)`, assembled.
fn assembled(files: &[(&str, String)]) -> Zones {
    let files: Vec<(String, String)> = files
        .iter()
        .map(|(id, text)| (format!("{DIR}/{id}/{META}"), text.clone()))
        .collect();
    let mut parts = BTreeMap::new();
    for (path, text) in &files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default()).expect("a set")
}

/// The key of the primaries that the zone at `apex` of `zones` carries.
fn carried(zones: &Zones, apex: &str) -> Option<Name<'static>> {
    zones
        .at_apex(&name(apex))
        .expect("a zone at the apex")
        .overrides()
        .notifiers()
        .expect("the notifiers of a secondary")
        .key()
        .cloned()
}

/// A primary, a stub, a catalog zone and a local root refuse `primary_key` at its place, with the
/// words of a key of a secondary. A secondary catalog zone, `[member]` and `[[group]]` refuse it
/// in this build. The control: a secondary takes it. Break: `refuse_secondary_keys` lets
/// `primary_key` through.
#[test]
fn each_kind_but_a_secondary_refuses_primary_key() {
    let line = "primary_key = \"xfr.example\"\n";
    for (kind, head, words) in [
        (
            "a primary",
            "name = \"home.arpa\"\n",
            "is a key of a secondary zone",
        ),
        (
            "a stub",
            "name = \"home.arpa\"\nkind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n",
            "is a key of a secondary zone",
        ),
        (
            "a catalog zone",
            "name = \"catalog.invalid\"\nkind = \"catalog\"\n",
            "is a key of a secondary zone",
        ),
        (
            "a local root",
            "name = \".\"\nkind = \"local_root\"\n",
            "a local root takes no NOTIFY",
        ),
        (
            "a secondary catalog zone",
            CATALOG,
            "a secondary catalog zone names no key of its primaries in this build",
        ),
    ] {
        let (setting, said) = refused(&format!("{head}{line}"));
        assert_eq!(setting.as_deref(), Some("primary_key"), "{kind}: {said}");
        assert!(said.contains(words), "{kind}: {said}");
    }
    for (table, setting) in [
        ("[member]\n", "member.primary_key"),
        ("[[group]]\nname = \"g\"\n", "group[0].primary_key"),
    ] {
        let (at, said) = refused(&format!("{CATALOG}{table}{line}"));
        assert_eq!(at.as_deref(), Some(setting), "{said}");
        assert!(
            said.contains("a member names no key from its catalog in this build"),
            "{said}"
        );
    }
    check(&format!("{SECONDARY}{line}")).unwrap();
}

/// A name that does not read, the root, and a name of 129 octets are refused at `primary_key`. The
/// control: a name with its last dot and in mixed case reads, in lower case, and a secondary with
/// no key reads with none. Break: the read keeps the case of the file.
#[test]
fn primary_key_reads_in_lower_case_and_refuses_a_bad_name() {
    let long = format!("{}.{}.example", "a".repeat(63), "b".repeat(55));
    assert_eq!(name(&long).wire_len(), 129);
    for (value, why) in [
        ("a..b", "is not a domain name"),
        (".", "a key name cannot be the root"),
        (long.as_str(), "at most 128 octets"),
    ] {
        let (setting, said) = refused(&format!("{SECONDARY}primary_key = {value:?}\n"));
        assert_eq!(setting.as_deref(), Some("primary_key"), "{said}");
        assert!(said.contains(why), "{said}");
    }
    let zones = assembled(&[(
        "corp",
        format!("{SECONDARY}primary_key = \"XFR.Corp.Example.\"\n"),
    )]);
    let key = carried(&zones, "corp.example").expect("the key");
    assert_eq!(key.wire(), name("xfr.corp.example.").wire());
    let raw: raw::Zone =
        toml::from_str(&format!("{SECONDARY}primary_key = \"Xfr.Corp\"\n")).unwrap();
    let meta = validate_meta(&raw, Path::new(META)).unwrap();
    let ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a secondary read as {:?}", meta.kind());
    };
    assert_eq!(
        secondary.primary_key().map(Name::wire),
        Some(name("xfr.corp.").wire())
    );
    let plain = assembled(&[("corp", String::from(SECONDARY))]);
    assert_eq!(carried(&plain, "corp.example"), None);
}

/// A member of a secondary catalog zone with no primaries of its own and its own `primary_key`:
/// the zone of the set, found at its apex in any case, carries the primaries of its catalog and
/// the key of its own file. A member that names no key carries none: a member never takes a key of
/// its catalog. Break: the member path builds its notifiers without the key of its file.
#[test]
fn a_member_keeps_its_own_key_beside_the_primaries_of_its_catalog() {
    let zones = assembled(&[
        ("catalog", String::from(CATALOG)),
        (
            "shop",
            format!("{MEMBER}primary_key = \"Shop.Key.Example\"\n"),
        ),
    ]);
    let member = zones
        .at_apex(&name("shop.partner.EXAMPLE"))
        .expect("the member");
    let notifiers = member.overrides().notifiers().expect("the notifiers");
    assert_eq!(notifiers.primaries(), &["10.0.0.4:53".parse().unwrap()]);
    assert_eq!(
        notifiers.key().map(Name::wire),
        Some(name("shop.key.example.").wire())
    );
    let plain = assembled(&[
        ("catalog", String::from(CATALOG)),
        ("shop", String::from(MEMBER)),
    ]);
    assert_eq!(carried(&plain, "shop.partner.example"), None);
}

/// A set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for one in names {
        keys.add(TsigKey::new(&name(one), TsigAlgorithm::HmacSha256, &[7; 32]).unwrap())
            .unwrap();
    }
    keys
}

/// A `primary_key` that the set does not hold warns once for its file, after the warnings of the
/// rules and of `notify_key` of the same file, in the words of the stack: the NOTIFY in, the
/// checks and the transfers stop. A secondary turned off warns too. A key that the set holds, in
/// another case, warns nothing. Break: no read of `primary_key` in the warnings.
#[test]
fn a_primary_key_that_the_set_does_not_hold_warns() {
    let zones = assembled(&[
        (
            "corp",
            format!("{SECONDARY}primary_key = \"lost.example\"\nnotify_key = \"lost.example\"\n"),
        ),
        (
            "off",
            String::from(
                "name = \"off.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
                 enabled = false\nprimary_key = \"lost.example\"\n",
            ),
        ),
        (
            "held",
            String::from(
                "name = \"held.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n\
                 primary_key = \"HELD.example\"\n",
            ),
        ),
    ]);
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let said: Vec<(PathBuf, String)> = key_warnings(&defaults, &zones, &keys(&["held.example"]))
        .into_iter()
        .map(|(path, warning)| (path, warning.to_string()))
        .collect();
    let primaries = |id: &str| {
        format!(
            "Zone {id} names TSIG key lost.example in primary_key. This server does not hold \
             that key, so it rejects NOTIFY and cannot check or transfer the zone."
        )
    };
    assert_eq!(
        said,
        [
            (
                PathBuf::from("zones/corp/zone.toml"),
                String::from(
                    "zone corp names the key lost.example for its NOTIFY, which this server does \
                     not hold, so it sends no NOTIFY"
                )
            ),
            (PathBuf::from("zones/corp/zone.toml"), primaries("corp")),
            (PathBuf::from("zones/off/zone.toml"), primaries("off")),
        ]
    );
    let every = keys(&["held.example", "lost.example"]);
    assert!(key_warnings(&defaults, &zones, &every).is_empty());
    let alone = TransferWarning::UnheldPrimaryKey {
        id: ZoneId::new("home").unwrap(),
        key: name("xfr.example."),
    };
    assert_eq!(
        alone.to_string(),
        "Zone home names TSIG key xfr.example in primary_key. This server does not hold that key, \
         so it rejects NOTIFY and cannot check or transfer the zone."
    );
}
