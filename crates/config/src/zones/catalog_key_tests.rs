//! The TSIG keys of a secondary catalog zone and of its members: `primary_key` and `notify_key` in
//! `[member]` and `[[group]]`, the cap of the names of keys in their rules, the catalog's own
//! `primary_key`, and the key that a member takes, the same for every reader. The refusals come
//! first, each beside its control.

use dns_proto::Name;

use super::*;

/// A secondary catalog zone at the id `catalog`, whose primary is 10.0.0.4, before its tables.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The check of `text` as the `zone.toml` of `catalog`, as `tadoru config validate` runs it.
fn check(text: &str) -> Result<(), ConfigError> {
    crate::check_file(Path::new("zones/catalog/zone.toml"), text)
}

/// The `zone.toml` of the member `id` of `catalog` at `id.partner.example`, in the groups
/// `groups`, with `lines` after it.
fn member(id: &str, groups: &[&str], lines: &str) -> String {
    let groups: Vec<String> = groups.iter().map(|group| format!("\"{group}\"")).collect();
    format!(
        "name = \"{id}.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"{id}\"\nmember_groups = [{}]\n{lines}",
        groups.join(", ")
    )
}

/// The files of a set, each `(id, text)`, as the paths of their `zone.toml`.
fn files(zones: &[(&str, String)]) -> Vec<(String, String)> {
    zones
        .iter()
        .map(|(id, text)| (format!("{DIR}/{id}/{META}"), text.clone()))
        .collect()
}

/// The parts of `files`, by zone.
fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The set of `zones`, assembled.
fn assembled(zones: &[(&str, String)]) -> Zones {
    let files = files(zones);
    assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set")
}

/// The key of the primaries of the zone `id` of `zones`, as each reader takes it: the compiled
/// zone, which the NOTIFY gate and the key turn read, and the secondary that the tries read. The
/// test holds the two to one key.
fn key_of(zones: &[(&str, String)], id: &str) -> Option<Name<'static>> {
    let set = assembled(zones);
    let zone = set
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .expect("the zone");
    let compiled = zone
        .overrides()
        .notifiers()
        .expect("the notifiers of a secondary")
        .key()
        .cloned();
    let files = files(zones);
    let secondaries = secondaries_in(
        Path::new(""),
        &parts_of(&files),
        &crate::zone_defaults::ZoneDefaults::default(),
    )
    .expect("the secondaries");
    let tried = secondaries
        .iter()
        .find(|secondary| secondary.id().as_str() == id)
        .expect("the secondary")
        .primary_key()
        .cloned();
    assert_eq!(compiled, tried, "{id}: the readers of the key differ");
    compiled
}

/// A name of a key that does not read is refused at its place in `[member]` and in a profile, for
/// `primary_key` and for `notify_key`. The control: a name in mixed case with its last dot reads,
/// in lower case. Break: the read of a key of a table left out, so any text is taken.
#[test]
fn a_key_of_a_table_is_read_at_its_place() {
    for (table, setting) in [
        ("[member]\n", "member"),
        (
            "[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\n",
            "group[1]",
        ),
    ] {
        for key in ["primary_key", "notify_key"] {
            let text = format!("{CATALOG}{table}{key} = \".\"\n");
            let refused = check(&text).expect_err(&text);
            assert_eq!(
                refused.setting.as_deref(),
                Some(format!("{setting}.{key}").as_str()),
                "{refused}"
            );
            check(&format!(
                "{CATALOG}{table}{key} = \"Xfr.Partner.Example.\"\n"
            ))
            .unwrap_or_else(|error| panic!("{setting}.{key}: {error}"));
        }
    }
    let raw: raw::Zone = toml::from_str(&format!(
        "{CATALOG}[member]\nprimary_key = \"Xfr.Partner.Example.\"\nnotify_key = \"N.Example\"\n"
    ))
    .unwrap();
    let ZoneKind::SecondaryCatalog(catalog) = validate_meta(&raw, Path::new(META)).unwrap().kind
    else {
        panic!("a secondary catalog zone");
    };
    assert_eq!(
        catalog.member().primary_key().map(Name::wire),
        Some(name("xfr.partner.example.").wire())
    );
    assert_eq!(
        catalog.member().notify_key().map(Name::wire),
        Some(name("n.example.").wire())
    );
}

/// The rules of `[member]` and of every profile name 32 keys at most together, each name of each
/// rule counted, a name that another rule names too included. The 33rd is refused at its place,
/// in a profile after `[member]`. The control: 32 are taken. Break: the cap off by one, or a name
/// counted once however many rules name it.
#[test]
fn the_names_of_keys_in_the_tables_are_capped() {
    let eight: Vec<String> = (0..8).map(|at| format!("\"k{at}.example\"")).collect();
    let rule = format!("[[member.transfer.allow]]\nkey = [{}]\n", eight.join(", "));
    let full = format!("{CATALOG}[member]\n{}", rule.repeat(4));
    check(&full).unwrap();
    let past = format!(
        "{full}[[group]]\nname = \"a\"\n[[group.transfer.allow]]\nkey = [\"k0.example\"]\n"
    );
    let refused = check(&past).expect_err("the 33rd name");
    assert_eq!(
        refused.setting.as_deref(),
        Some("group[0].transfer.allow[0].key[0]"),
        "{refused}"
    );
    assert!(refused.to_string().contains("32"), "{refused}");
}

/// The key of the primaries of a member, at each step of its order, the same for the compiled
/// zone and for the secondary of the tries: its own key, else its first profile in the order of
/// the catalog's file (not of `member_groups`), else `[member]`, and never the catalog's own key.
/// Breaks: a member left on its own key in one reader, the profile skipped, the profile chosen by
/// the order of `member_groups`, and the catalog's own key taken.
#[test]
fn a_member_takes_the_key_of_its_profile() {
    let tables = format!(
        "{CATALOG}primary_key = \"catalog.key\"\n[member]\nprimary_key = \"member.key\"\n\
         [[group]]\nname = \"b\"\nprimary_key = \"B.Key\"\n[[group]]\nname = \"a\"\n\
         primary_key = \"a.key\"\n[[group]]\nname = \"plain\"\n"
    );
    let zones = [
        ("catalog", tables),
        ("own", member("own", &["a"], "primary_key = \"Own.Key\"\n")),
        ("both", member("both", &["a", "b"], "")),
        ("first", member("first", &["a"], "")),
        ("plain", member("plain", &["plain"], "")),
        ("none", member("none", &[], "")),
    ];
    for (id, key) in [
        ("own", "own.key."),
        ("both", "b.key."),
        ("first", "a.key."),
        ("plain", "member.key."),
        ("none", "member.key."),
        ("catalog", "catalog.key."),
    ] {
        assert_eq!(
            key_of(&zones, id).map(|key| key.wire().to_vec()),
            Some(name(key).wire().to_vec()),
            "{id}"
        );
    }
    // Only the catalog names a key: its members take none.
    let alone = [
        (
            "catalog",
            format!("{CATALOG}primary_key = \"catalog.key\"\n"),
        ),
        ("none", member("none", &[], "")),
    ];
    assert_eq!(key_of(&alone, "none"), None);
}

/// The key of the NOTIFY of a member: its own, else its first profile, else `[member]`, else the
/// key of `[zones]`. Break: a member that takes no key of its tables.
#[test]
fn a_member_takes_the_notify_key_of_its_profile() {
    let catalog = |member: &str| {
        format!(
            "{CATALOG}{member}[[group]]\nname = \"a\"\nnotify_key = \"a.notify\"\n[[group]]\n\
             name = \"plain\"\n"
        )
    };
    let raw: raw::Server = toml::from_str("[zones]\nnotify_key = \"zones.notify\"\n").unwrap();
    let server = crate::Server::validate(raw, Path::new("server.toml")).unwrap();
    let defaults = server.zone_defaults();
    let with_member = [
        (
            "catalog",
            catalog("[member]\nnotify_key = \"member.notify\"\n"),
        ),
        (
            "own",
            member("own", &["a"], "notify_key = \"own.notify\"\n"),
        ),
        ("first", member("first", &["a"], "")),
        ("plain", member("plain", &["plain"], "")),
    ];
    let without = [
        ("catalog", catalog("")),
        ("plain", member("plain", &["plain"], "")),
    ];
    for (zones, id, key) in [
        (&with_member[..], "own", "own.notify."),
        (&with_member[..], "first", "a.notify."),
        (&with_member[..], "plain", "member.notify."),
        (&without[..], "plain", "zones.notify."),
    ] {
        let set = assembled(zones);
        let zone = set.iter().find(|zone| zone.id().as_str() == id).unwrap();
        assert_eq!(
            crate::notify::key_of(zone, defaults).map(|key| key.wire().to_vec()),
            Some(name(key).wire().to_vec()),
            "{id}"
        );
    }
}

/// A member that takes the rules of its profile takes their keys, and its file writes no rule: the
/// read of the zone shows none as its own. Break: the keys of a rule of a profile dropped.
#[test]
fn a_member_takes_the_keyed_rules_of_its_profile() {
    let zones = [
        (
            "catalog",
            format!(
                "{CATALOG}[member]\n[[member.transfer.allow]]\nkey = [\"Xfr.Partner.Example\"]\n"
            ),
        ),
        ("shop", member("shop", &[], "")),
    ];
    let set = assembled(&zones);
    let shop = set
        .iter()
        .find(|zone| zone.id().as_str() == "shop")
        .unwrap();
    let rules = shop.overrides().transfer().expect("the rules in force");
    assert_eq!(rules.rules().len(), 1);
    assert_eq!(rules.rules()[0].keys(), &[name("xfr.partner.example.")]);
    assert!(rules.rules()[0].networks().is_empty());
    assert_eq!(shop.overrides().transfer_written(), None);
}

/// A member shows as its own only the keys that its file names: a key of its profile is marked as
/// taken, and `set_here` leaves it out. The control: a member that names both keys shows both.
/// Breaks: a written read that ignores the mark of a taken key, for each of the two keys.
#[test]
fn a_member_shows_only_the_keys_of_its_own_file() {
    let zones = [
        (
            "catalog",
            format!(
                "{CATALOG}[member]\nprimary_key = \"member.key\"\nnotify_key = \"member.notify\"\n"
            ),
        ),
        ("taken", member("taken", &[], "")),
        (
            "own",
            member(
                "own",
                &[],
                "primary_key = \"own.key\"\nnotify_key = \"own.notify\"\n",
            ),
        ),
    ];
    let set = assembled(&zones);
    let zone = |id: &str| set.iter().find(|zone| zone.id().as_str() == id).unwrap();
    let taken = zone("taken").overrides();
    assert_eq!(taken.primary_key_written(), None);
    assert_eq!(taken.notify_key_written(), None);
    assert!(taken.notify_key().is_some());
    let here = taken.consumer().unwrap().set_here();
    assert!(
        !here.contains(&"primary_key") && !here.contains(&"notify_key"),
        "{here:?}"
    );
    let own = zone("own").overrides();
    assert_eq!(own.primary_key_written(), Some(&name("own.key.")));
    assert_eq!(own.notify_key_written(), Some(&name("own.notify.")));
    let here = own.consumer().unwrap().set_here();
    assert!(
        here.contains(&"primary_key") && here.contains(&"notify_key"),
        "{here:?}"
    );
}
