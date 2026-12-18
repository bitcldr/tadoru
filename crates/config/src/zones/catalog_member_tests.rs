//! The member keys of `zone.toml` (`catalog`, `catalog_groups`, `catalog_leaving` and
//! `catalog_epoch`): each key and its bounds, the checks across the zones of a set, the members
//! that the build of a catalog zone takes, and the warnings of a revision about them.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use super::*;
use crate::transfer::{CatalogWarning, catalog_warnings};

/// The parts of the files of a set, by zone.
fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The two files of the primary `id` at `name`, with `lines` after its name, and `records` after
/// its SOA, its NS set and the address of its server.
pub(super) fn primary(id: &str, name: &str, lines: &str, records: &str) -> Vec<(String, String)> {
    vec![
        (
            format!("{DIR}/{id}/{META}"),
            format!("name = {name:?}\n{lines}"),
        ),
        (
            format!("{DIR}/{id}/{RECORDS}"),
            format!(
                "$TTL 300\n@ IN SOA ns.{name}. admin.{name}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{name}.\nns IN A 192.0.2.2\n{records}"
            ),
        ),
    ]
}

/// The file of the catalog zone `id` at `name`, with `lines` after its name and kind.
pub(super) fn catalog(id: &str, name: &str, lines: &str) -> (String, String) {
    (
        format!("{DIR}/{id}/{META}"),
        format!("name = {name:?}\nkind = \"catalog\"\n{lines}"),
    )
}

/// The zones of the set of `files`.
fn set(files: &[(String, String)]) -> Result<Zones, ConfigError> {
    assemble(
        Path::new(""),
        parts_of(files),
        Served::Upstream,
        &Catalogs::default(),
    )
}

/// The refusal of the set of `files`: its file, its setting and its words.
fn refusal(files: &[(String, String)]) -> (PathBuf, Option<String>, String) {
    let refused = set(files).expect_err("a refusal");
    (
        refused.file.clone(),
        refused.setting.clone(),
        refused.problem,
    )
}

/// The members of the catalog zone `id` of `zones`, read back from its records: the label, the
/// zone, the `coo` and the groups of each.
fn members(zones: &Zones, id: &str) -> Vec<(String, String, Option<String>, Vec<String>)> {
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .expect("the catalog zone is in the set");
    zone::catalog::Catalog::read(zone)
        .expect("the build reads as a catalog")
        .members()
        .iter()
        .map(|member| {
            (
                member.label().to_string(),
                member.zone().to_string(),
                member.coo().map(ToString::to_string),
                member.groups().iter().map(ToString::to_string).collect(),
            )
        })
        .collect()
}

/// `zone.toml` of `corp.example` of the kind `kind` with `lines`, judged alone: its member keys, or
/// the setting and the words of its refusal.
fn judged(kind: &str, lines: &str) -> Result<Option<CatalogMember>, (Option<String>, String)> {
    let needs = match kind {
        "secondary" => "primaries = [\"10.0.0.53\"]\n",
        _ => "",
    };
    let text = format!("name = \"corp.example\"\nkind = {kind:?}\n{needs}{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
        .map(|checked| checked.member().cloned())
        .map_err(|refused| (refused.setting.clone(), refused.problem))
}

/// The setting of the refusal of `lines` on a primary, beside the words that it holds.
fn refused_key(lines: &str) -> (String, String) {
    let (setting, words) = judged("primary", lines).expect_err("a refusal");
    (setting.unwrap_or_default(), words)
}

/// Each key and each bound on a primary: `catalog` and `catalog_leaving` are ids of zones,
/// `catalog_groups` holds 0 to 8 values of 1 to 255 characters of printable ASCII, each once, and
/// `catalog_epoch` is 0 to 65,535. Each refusal names its key, beside a control that passes at the
/// bound. Break: let a ninth group, a value of 256 characters, an empty value, a value twice or an
/// epoch of 65,536 pass, or refuse the bound itself.
#[test]
fn each_member_key_is_held_to_its_bounds() {
    let member = judged(
        "primary",
        "catalog = \"catalog\"\ncatalog_groups = [\"operator-x-foo\", \"b\"]\n\
         catalog_leaving = \"old-catalog\"\ncatalog_epoch = 65535\n",
    )
    .expect("the keys at their bounds")
    .expect("a member");
    assert_eq!(member.catalog().as_str(), "catalog");
    assert_eq!(member.leaving().map(ZoneId::as_str), Some("old-catalog"));
    assert_eq!(member.epoch().value(), 65535);
    let groups: Vec<&str> = member
        .groups()
        .iter()
        .map(zone::catalog::GroupValue::as_str)
        .collect();
    assert_eq!(groups, ["operator-x-foo", "b"]);
    // The defaults: no group, no catalog to leave, and the epoch 0.
    let plain = judged("primary", "catalog = \"catalog\"\n")
        .unwrap()
        .unwrap();
    assert_eq!(
        (plain.groups().len(), plain.leaving(), plain.epoch().value()),
        (0, None, 0)
    );

    let ids = |count: usize| {
        (0..count)
            .map(|at| format!("\"g{at}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let with = |groups: &str| format!("catalog = \"catalog\"\ncatalog_groups = [{groups}]\n");
    judged("primary", &with(&ids(8))).expect("eight groups");
    let (key, words) = refused_key(&with(&ids(9)));
    assert_eq!(key, "catalog_groups");
    assert!(words.contains("holds 9 values"), "{words}");
    let long = |count: usize| format!("{:?}", "x".repeat(count));
    judged("primary", &with(&long(255))).expect("a value of 255 characters");
    for bad in [
        long(256),
        String::from("\"\""),
        String::from("\"caf\u{e9}\""),
    ] {
        let (key, words) = refused_key(&with(&bad));
        assert_eq!(key, "catalog_groups", "{bad}");
        assert!(words.contains("printable ASCII"), "{words}");
    }
    judged("primary", &with("\" ~\"")).expect("the space and the tilde");
    let (key, words) = refused_key(&with("\"a\", \"b\", \"a\""));
    assert_eq!(key, "catalog_groups");
    assert!(words.contains("\"a\" twice"), "{words}");
    judged("primary", &with("\"a\", \"A\"")).expect("two values in two cases");

    let (key, words) = refused_key("catalog = \"catalog\"\ncatalog_epoch = 65536\n");
    assert_eq!(key, "catalog_epoch");
    assert!(
        words.contains("is 65536, and an epoch is 0 to 65535"),
        "{words}"
    );
    judged("primary", "catalog = \"catalog\"\ncatalog_epoch = 0\n").expect("the epoch 0");
    for (key, lines) in [
        ("catalog", "catalog = \"Catalog\"\n"),
        ("catalog", "catalog = \"\"\n"),
        (
            "catalog_leaving",
            "catalog = \"catalog\"\ncatalog_leaving = \"old/catalog\"\n",
        ),
    ] {
        let (setting, words) = refused_key(lines);
        assert_eq!(setting, key, "{lines}");
        assert!(words.contains("is not the id of a zone"), "{words}");
    }
    // `catalog_epoch` alone keeps its bound.
    let (key, words) = refused_key("catalog_epoch = 70000\n");
    assert_eq!(key, "catalog_epoch");
    assert!(words.contains("is 70000"), "{words}");
}

/// `catalog_groups`, `catalog_leaving` and `catalog_epoch` alone are refused, each naming
/// `catalog`, and `catalog_leaving` equal to `catalog` is refused. Break: let a key pass without
/// `catalog`,
/// or let a zone leave the catalog zone that it joins.
#[test]
fn catalog_leaving_alone_and_equal_to_catalog_are_refused() {
    let (key, words) = refused_key("catalog_leaving = \"old-catalog\"\n");
    assert_eq!(key, "catalog_leaving");
    assert!(words.contains("is here without catalog"), "{words}");
    let (key, words) = refused_key("catalog_groups = [\"a\"]\n");
    assert_eq!(key, "catalog_groups");
    assert!(words.contains("is here without catalog"), "{words}");
    let (key, words) = refused_key("catalog_epoch = 7\n");
    assert_eq!(key, "catalog_epoch");
    assert!(words.contains("is here without catalog"), "{words}");
    let (key, words) = refused_key("catalog = \"catalog\"\ncatalog_leaving = \"catalog\"\n");
    assert_eq!(key, "catalog_leaving");
    assert!(words.contains("the catalog zone of catalog too"), "{words}");
    // The control: another catalog zone to leave.
    judged(
        "primary",
        "catalog = \"catalog\"\ncatalog_leaving = \"old-catalog\"\n",
    )
    .expect("a zone that leaves another catalog zone");
}

/// A stub and a catalog zone refuse each member key with the words "a catalog lists a primary or a
/// secondary". A primary and a secondary take them. Break: let a stub or a catalog zone take a
/// member key, or refuse it on a primary or a secondary.
#[test]
fn a_stub_that_names_a_catalog_is_refused() {
    for key in [
        "catalog = \"catalog\"\n",
        "catalog_groups = [\"a\"]\n",
        "catalog_leaving = \"other\"\n",
        "catalog_epoch = 1\n",
    ] {
        let named = key.split(' ').next().unwrap();
        for kind in ["stub", "catalog"] {
            let (setting, words) = judged(kind, key).expect_err("a member key");
            assert_eq!(setting.as_deref(), Some(named), "{kind} {key}");
            assert!(
                words.contains("A catalog lists a primary or a secondary"),
                "{words}"
            );
            assert!(words.contains(&format!("this zone is {kind:?}")), "{words}");
        }
    }
    assert!(judged("primary", "catalog = \"catalog\"\n").is_ok());
    let member = judged(
        "secondary",
        "catalog = \"catalog\"\ncatalog_groups = [\"a\"]\ncatalog_leaving = \"other\"\n\
         catalog_epoch = 1\n",
    )
    .expect("a secondary takes the member keys")
    .expect("the member keys");
    assert_eq!(member.catalog().as_str(), "catalog");
    assert_eq!(member.leaving().map(ZoneId::as_str), Some("other"));
    assert_eq!(member.epoch().value(), 1);
    // A stub in a set is refused in the same words.
    let stub = |lines: &str| {
        vec![
            catalog("catalog", "catalog.invalid", ""),
            (
                format!("{DIR}/corp/{META}"),
                format!(
                    "name = \"corp.example\"\nkind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n\
                     {lines}"
                ),
            ),
        ]
    };
    let (file, setting, problem) = refusal(&stub("catalog = \"catalog\"\n"));
    assert_eq!(
        (file, setting.as_deref()),
        (PathBuf::from("zones/corp/zone.toml"), Some("catalog"))
    );
    assert!(
        problem.contains("A catalog lists a primary or a secondary"),
        "{problem}"
    );
    // The control: the same stub with its line of `catalog` deleted.
    set_ok(&stub(""));
}

/// `catalog` and `catalog_leaving` each name a catalog zone of the set: an id of no zone, and the
/// id of a primary, are refused with the place of the key. Break: let an id of no catalog zone
/// pass, or name the file of the catalog zone.
#[test]
fn a_member_names_a_catalog_zone_of_the_set() {
    let mut files = vec![catalog("catalog", "catalog.invalid", "")];
    files.extend(primary("other", "other.example", "", ""));
    for (lines, key, words) in [
        (
            "catalog = \"gone\"\n",
            "catalog",
            "holds no zone of that id",
        ),
        ("catalog = \"other\"\n", "catalog", "not a catalog zone"),
        (
            "catalog = \"catalog\"\ncatalog_leaving = \"gone\"\n",
            "catalog_leaving",
            "holds no zone of that id",
        ),
        (
            "catalog = \"catalog\"\ncatalog_leaving = \"other\"\n",
            "catalog_leaving",
            "not a catalog zone",
        ),
    ] {
        let mut set = files.clone();
        set.extend(primary("example-com", "example.com", lines, ""));
        let (file, setting, problem) = refusal(&set);
        assert_eq!(
            (file, setting.as_deref()),
            (PathBuf::from("zones/example-com/zone.toml"), Some(key)),
            "{lines}"
        );
        assert!(problem.contains(words), "{problem}");
    }
    // A revision that deletes a catalog zone that a zone still names is refused there too.
    let mut gone = primary("example-com", "example.com", "catalog = \"catalog\"\n", "");
    gone.extend(primary("other", "other.example", "", ""));
    let (_, setting, _) = refusal(&gone);
    assert_eq!(setting.as_deref(), Some("catalog"));
    // The control: the catalog zone of the set.
    let mut set = files.clone();
    set.extend(primary(
        "example-com",
        "example.com",
        "catalog = \"catalog\"\n",
        "",
    ));
    set_ok(&set);
}

/// The set of `files`, which the checks pass.
pub(super) fn set_ok(files: &[(String, String)]) -> Zones {
    set(files).unwrap_or_else(|refused| panic!("{refused}"))
}

/// A member below the name of its catalog zone is refused with the key that names that catalog
/// zone, `catalog` or `catalog_leaving`, and a member at it as two zones at one name. A zone above
/// the catalog zone passes. Break: let a
/// member below its catalog zone pass, or check the catalog zone of `catalog` alone.
#[test]
fn a_member_below_its_catalog_is_refused() {
    let catalogs = vec![
        catalog("catalog", "catalog.example.com", ""),
        catalog("old", "old.example.org", ""),
    ];
    for (id, name, lines, key) in [
        (
            "inside",
            "x.catalog.example.com",
            "catalog = \"catalog\"\n",
            "catalog",
        ),
        (
            "leaving",
            "y.old.example.org",
            "catalog = \"catalog\"\ncatalog_leaving = \"old\"\n",
            "catalog_leaving",
        ),
    ] {
        let mut files = catalogs.clone();
        files.extend(primary(id, name, lines, ""));
        let (file, setting, problem) = refusal(&files);
        assert_eq!(
            (file, setting.as_deref()),
            (PathBuf::from(format!("zones/{id}/zone.toml")), Some(key)),
            "{name}"
        );
        assert!(problem.contains("at or below its name"), "{problem}");
    }
    // A member at the name of its catalog zone is two zones at one name.
    let mut files = catalogs.clone();
    files.extend(primary(
        "at",
        "catalog.example.com",
        "catalog = \"catalog\"\n",
        "",
    ));
    let (_, setting, problem) = refusal(&files);
    assert_eq!(setting.as_deref(), Some("zones"));
    assert!(
        problem.contains("are both called catalog.example.com."),
        "{problem}"
    );
    // The control: the primary above the catalog zone that lists it.
    let mut files = catalogs.clone();
    files.extend(primary(
        "example-com",
        "example.com",
        "catalog = \"catalog\"\n",
        "",
    ));
    let zones = set_ok(&files);
    assert_eq!(members(&zones, "catalog").len(), 1);
}

/// The build of a catalog zone takes the zones that name it: each at its label, with its groups,
/// whether it is turned on or off, and the catalog zone of `catalog_leaving` lists the zone with a
/// `coo` to the name of the catalog zone of `catalog`, at the same label. A zone that names no
/// catalog zone is in neither. Break: build the catalog with no member, drop the groups or the
/// `coo`, or leave out a member that is off.
#[test]
fn the_build_takes_its_members() {
    let mut files = vec![
        catalog("catalog", "catalog.invalid", ""),
        catalog("old", "OLD.invalid", ""),
    ];
    files.extend(primary(
        "example-com",
        "example.com",
        "catalog = \"catalog\"\ncatalog_groups = [\"operator-x-foo\"]\ncatalog_leaving = \"old\"\n",
        "",
    ));
    files.extend(primary(
        "example-net",
        "Example.NET",
        "enabled = false\ncatalog = \"catalog\"\n",
        "",
    ));
    files.extend(primary("example-org", "example.org", "", ""));
    let zones = set_ok(&files);
    let net = zone::catalog::label_of(
        &Name::from_text("example.net").unwrap(),
        zone::catalog::Epoch::new(0),
        0,
    )
    .to_string();
    assert_eq!(
        members(&zones, "catalog"),
        [
            (
                String::from("xcagvnti"),
                String::from("example.com."),
                None,
                vec![String::from("operator-x-foo")],
            ),
            (net, String::from("example.net."), None, vec![]),
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    assert_eq!(
        members(&zones, "old"),
        [(
            String::from("xcagvnti"),
            String::from("example.com."),
            Some(String::from("catalog.invalid.")),
            vec![String::from("operator-x-foo")],
        )]
    );
    // A new epoch gives the member a new label.
    let mut epoch = files.clone();
    epoch.retain(|(path, _)| !path.starts_with("zones/example-com/"));
    epoch.extend(primary(
        "example-com",
        "example.com",
        "catalog = \"catalog\"\ncatalog_epoch = 1\n",
        "",
    ));
    let zones = set_ok(&epoch);
    let labels: Vec<String> = members(&zones, "catalog")
        .into_iter()
        .filter(|(_, zone, _, _)| zone == "example.com.")
        .map(|(label, ..)| label)
        .collect();
    assert_eq!(labels, ["ie5boo2a"]);
}

/// Two zones at one name that both name a catalog zone are refused by the rules of the names of
/// the set, before the build of the catalog zone, which would refuse a member twice. Break: run
/// the rules of the names after the builds.
#[test]
fn two_members_at_one_name_are_refused_as_two_zones() {
    let mut files = vec![catalog("catalog", "catalog.invalid", "")];
    files.extend(primary("a", "example.com", "catalog = \"catalog\"\n", ""));
    files.extend(primary("b", "EXAMPLE.com", "catalog = \"catalog\"\n", ""));
    let (file, setting, problem) = refusal(&files);
    assert_eq!(
        (file, setting.as_deref()),
        (PathBuf::from(""), Some("zones"))
    );
    assert_eq!(
        problem,
        "zones a and b are both called EXAMPLE.com., and one name has one answer"
    );
}

/// Two catalog zones at one name, and a member that leaves one for the other, are refused as two
/// zones at one name, and not as a `coo` of a catalog zone to itself. Break: run the rules of the
/// names after the builds, or leave the catalog zones out of them.
#[test]
fn two_catalogs_at_one_name_are_refused_as_two_zones() {
    let mut files = vec![
        catalog("catalog", "catalog.invalid", ""),
        catalog("old", "CATALOG.invalid", ""),
    ];
    files.extend(primary(
        "example-com",
        "example.com",
        "catalog = \"catalog\"\ncatalog_leaving = \"old\"\n",
        "",
    ));
    let (file, setting, problem) = refusal(&files);
    assert_eq!(
        (file, setting.as_deref()),
        (PathBuf::from(""), Some("zones"))
    );
    assert_eq!(
        problem,
        "zones catalog and old are both called CATALOG.invalid., and one name has one answer"
    );
    // The control: the second catalog zone at another name.
    files[1] = catalog("old", "old.invalid", "");
    set_ok(&files);
}

/// The files of a catalog zone with the two members whose labels meet at the epoch `epoch`.
fn met_at(epoch: u16) -> Vec<(String, String)> {
    let lines = format!("catalog = \"catalog\"\ncatalog_epoch = {epoch}\n");
    let mut files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
    files.extend(primary("m1", "m1335177.example", &lines, ""));
    files.extend(primary("m2", "m161296.example", &lines, ""));
    files
}

/// The read of a set gives each member that takes a salt, and logs nothing: `m161296.example` takes
/// the salt 1 in the catalog zone `catalog`, and meets `m1335177.example`. Its log line, `a catalog
/// zone gave a member a salt`, holds the catalog zone, the name, the salt and the name whose label
/// it meets. At the epoch 1, where the two labels do not meet, the read gives none. Break: give
/// nothing, give each member, give the earlier name as salted, or log in the read.
#[test]
fn a_member_that_takes_a_salt_is_named_with_its_line() {
    let read = |files: &[(String, String)]| {
        let mut salted = Vec::new();
        let logged = tests::logged(|| {
            let catalogs = Catalogs::default();
            let parts = parts_of(files);
            salted = assemble_salted(Path::new(""), parts, Served::Upstream, &catalogs)
                .unwrap()
                .1;
        });
        assert!(!logged.contains("a salt"), "{logged}");
        salted
    };
    let salted = read(&met_at(0));
    let named: Vec<(String, String, u8, String)> = salted
        .iter()
        .map(|one| {
            let member = one.member();
            (
                one.catalog().to_string(),
                member.zone().to_string(),
                member.salt(),
                member.meets().to_string(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [(
            String::from("catalog"),
            String::from("m161296.example."),
            1,
            String::from("m1335177.example."),
        )]
    );
    let logged = tests::logged(|| salted.iter().for_each(SaltedMember::log));
    let line = plain(
        logged
            .lines()
            .find(|line| line.contains("a catalog zone gave a member a salt"))
            .unwrap_or_default(),
    );
    for field in [
        "catalog=catalog",
        "name=m161296.example.",
        "salt=1",
        "meets=m1335177.example.",
    ] {
        assert!(line.contains(field), "{field}: {logged}");
    }
    assert_eq!(read(&met_at(1)), []);
}

/// `line` with no escape of a terminal color.
fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(next) = chars.next() {
        if next == '\u{1b}' {
            chars.by_ref().find(|end| *end == 'm');
        } else {
            out.push(next);
        }
    }
    out
}

/// The snapshot of `zones`, whose catalog zones are `catalogs`, with the `[zones]` of `server`.
pub(super) fn snapshot(zones: Zones, catalogs: &[&str], server: &str) -> crate::Snapshot {
    let raw: raw::Server = toml::from_str(server).expect("a server.toml that parses");
    let server = crate::Server::validate(raw, Path::new("server.toml")).expect("a server.toml");
    let mut snapshot = crate::Snapshot::new(
        1,
        crate::Node::default(),
        server,
        crate::Blocking::default(),
        crate::clients::Checked::default(),
        BTreeMap::new(),
        Arc::new(zones),
    );
    let ids: HashSet<ZoneId> = catalogs.iter().map(|id| ZoneId::new(id).unwrap()).collect();
    snapshot = snapshot.with_catalogs(Arc::new(ids));
    snapshot
}

/// The words of each warning about the catalog zones of `files`, with its file.
fn warned(files: &[(String, String)], server: &str) -> Vec<(PathBuf, String)> {
    let snapshot = snapshot(set_ok(files), &["catalog"], server);
    catalog_warnings(&snapshot, None)
        .into_iter()
        .map(|(path, warning)| (path, warning.to_string()))
        .collect()
}

const READ_BY: &str = "[[transfer.allow]]\nfrom = [\"192.0.2.53\", \"198.51.100.0/24\"]\n";

/// A member whose transfer rules refuse a network that the rules of its catalog zone allow warns,
/// naming that network, at the file of its rules: its `zone.toml`, or `server.toml` where it takes
/// the rules of `[zones]`. A member that allows both, or that is off, does not. Break: compare with
/// the rules of `[zones]` alone, or warn for a member that holds every network.
#[test]
fn a_member_whose_rules_refuse_a_reader_of_its_catalog_warns() {
    let with = |member: &str| {
        let mut files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
        files.extend(primary(
            "example-com",
            "example.com",
            &format!("catalog = \"catalog\"\n{member}"),
            "",
        ));
        files
    };
    let own = with("[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n");
    assert_eq!(
        warned(&own, ""),
        [(
            PathBuf::from("zones/example-com/zone.toml"),
            String::from(
                "zone example-com is a member of catalog catalog, and its transfer rules refuse \
                 198.51.100.0/24, which can read the catalog"
            )
        )]
    );
    let from_table = warned(&with(""), "");
    assert_eq!(
        from_table,
        [(
            PathBuf::from("server.toml"),
            String::from(
                "zone example-com is a member of catalog catalog, and its transfer rules refuse \
                 192.0.2.53 and 198.51.100.0/24, which can read the catalog"
            )
        )]
    );
    // The control: a member that allows both, by its own rules or by those of `[zones]`, and one
    // that is off.
    let both = "[[transfer.allow]]\nfrom = [\"192.0.2.0/24\", \"198.51.100.0/24\"]\n";
    assert_eq!(warned(&with(both), ""), []);
    let table = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\", \"198.51.100.0/24\"]\n";
    assert_eq!(warned(&with(""), table), []);
    assert_eq!(warned(&with("enabled = false\n"), ""), []);
}

/// A member that holds an ANAME, and whose rules reach no network, warns at its `records.zone`.
/// Where its rules reach a network, the warning of its transfers says it already, so the catalog
/// adds none. A member with no ANAME does not warn. Break: drop the warning, warn for each
/// member, or warn where the rules of the member reach a network.
#[test]
fn a_member_with_an_aname_warns() {
    let with = |rules: &str, records: &str| {
        let mut files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
        files.extend(primary(
            "example-com",
            "example.com",
            &format!("catalog = \"catalog\"\n{rules}"),
            records,
        ));
        files
    };
    let aname = "@ IN ANAME ns.dynamic.test.\n";
    let said: Vec<String> = warned(&with("", aname), "")
        .into_iter()
        .filter(|(path, _)| path == Path::new("zones/example-com/records.zone"))
        .map(|(_, warning)| warning)
        .collect();
    assert_eq!(
        said,
        [
            "zone example-com is a member of catalog catalog, and it holds an ANAME, which no \
          transfer carries"
        ]
    );
    let both = "[[transfer.allow]]\nfrom = [\"192.0.2.53\", \"198.51.100.0/24\"]\n";
    assert_eq!(warned(&with(both, aname), ""), []);
    let snapshot = snapshot(set_ok(&with(both, aname)), &["catalog"], "");
    let transfers = crate::transfer::warnings(snapshot.server.zone_defaults(), &snapshot.zones);
    assert!(
        transfers.iter().any(|(_, warning)| matches!(
            warning,
            crate::transfer::TransferWarning::Aname { id } if id.as_str() == "example-com"
        )),
        "{transfers:?}"
    );
    assert_eq!(
        warned(&with("", ""), "").len(),
        1,
        "the Refuses warning alone"
    );
}

/// A catalog zone with no transfer rule, its own or of `[zones]`, warns at its `zone.toml`. One
/// with a rule of either, and one that is off, does not. Break: read the rules of the zone alone,
/// or warn for a catalog that is off.
#[test]
fn a_catalog_with_no_transfer_rule_warns() {
    let unread = vec![(
        PathBuf::from("zones/catalog/zone.toml"),
        String::from("catalog catalog has no transfer rule, so no consumer can read it"),
    )];
    assert_eq!(
        warned(&[catalog("catalog", "catalog.invalid", "")], ""),
        unread
    );
    let closed = "[transfer]\nallow = []\n";
    let table = "[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    assert_eq!(
        warned(&[catalog("catalog", "catalog.invalid", closed)], table),
        unread
    );
    assert_eq!(
        warned(&[catalog("catalog", "catalog.invalid", READ_BY)], ""),
        []
    );
    assert_eq!(
        warned(&[catalog("catalog", "catalog.invalid", "")], table),
        []
    );
    assert_eq!(
        warned(
            &[catalog("catalog", "catalog.invalid", "enabled = false\n")],
            ""
        ),
        []
    );
}

/// A catalog zone whose name changed from the revision in force warns with both names, also where
/// it is off. The same name in another case, a zone that was no catalog zone before, and no
/// revision before, do not. Break: compare with the name in case, or warn where no revision was in
/// force.
#[test]
fn a_catalog_that_changed_its_name_warns() {
    let of = |name: &str, lines: &str, kind: &[&str]| {
        snapshot(
            set_ok(&[catalog("catalog", name, &format!("{lines}{READ_BY}"))]),
            kind,
            "",
        )
    };
    let before = of("catalog.invalid", "", &["catalog"]);
    let renamed = |after: &crate::Snapshot, before: Option<&crate::Snapshot>| {
        catalog_warnings(after, before)
            .into_iter()
            .filter(|(_, warning)| matches!(warning, CatalogWarning::Renamed { .. }))
            .map(|(path, warning)| (path, warning.to_string()))
            .collect::<Vec<_>>()
    };
    let said = (
        PathBuf::from("zones/catalog/zone.toml"),
        String::from(
            "catalog catalog changed its name from catalog.invalid. to catalog2.invalid., and \
             each consumer reads catalog.invalid. and keeps its members until that copy expires",
        ),
    );
    let after = of("catalog2.invalid", "", &["catalog"]);
    assert_eq!(renamed(&after, Some(&before)), std::slice::from_ref(&said));
    let off = of("catalog2.invalid", "enabled = false\n", &["catalog"]);
    assert_eq!(renamed(&off, Some(&before)), [said]);
    assert_eq!(renamed(&after, None), []);
    let cased = of("CATALOG.invalid", "", &["catalog"]);
    assert_eq!(renamed(&cased, Some(&before)), []);
    let was_not = of("catalog.invalid", "", &[]);
    assert_eq!(renamed(&after, Some(&was_not)), []);
}

/// A new revision that renames a catalog zone logs the warning once, when it is published. The
/// same revision published again logs nothing. Break: log the warnings with no revision before.
#[test]
fn the_publish_of_a_renamed_catalog_logs_its_warning() {
    let of = |name: &str, revision: u64| {
        let mut snapshot = snapshot(
            set_ok(&[catalog("catalog", name, READ_BY)]),
            &["catalog"],
            "",
        );
        snapshot.revision = revision;
        snapshot
    };
    let live = crate::Live::new(of("catalog.invalid", 1));
    let logged = tests::logged(|| live.publish_after(of("catalog2.invalid", 2), |_| {}));
    assert_eq!(
        logged
            .matches("changed its name from catalog.invalid.")
            .count(),
        1,
        "{logged}"
    );
    let logged = tests::logged(|| live.publish_after(of("catalog2.invalid", 2), |_| {}));
    assert!(!logged.contains("changed its name"), "{logged}");
}

/// The log of a revision with 70 members whose rules refuse a reader of their catalog zone writes
/// 64 warnings one by one, and one line that counts the rest, which names the catalog zones. Break:
/// leave the warnings of the catalog zones out of the cap.
#[test]
fn the_log_of_a_revision_caps_the_warnings_of_its_catalog_zones() {
    let mut files = vec![catalog("catalog", "catalog.invalid", READ_BY)];
    for at in 0..70 {
        files.extend(primary(
            &format!("m{at}"),
            &format!("m{at}.example"),
            "catalog = \"catalog\"\n",
            "",
        ));
    }
    let snapshot = snapshot(set_ok(&files), &["catalog"], "");
    let catalogs = catalog_warnings(&snapshot, None).len();
    let transfers = crate::transfer::warnings(snapshot.server.zone_defaults(), &snapshot.zones);
    assert_eq!((catalogs, transfers.len()), (70, 1));
    let logged = tests::logged(|| crate::transfer::log_warnings(&snapshot));
    assert_eq!(
        logged.lines().filter(|line| line.contains("WARN")).count(),
        65
    );
    assert_eq!(logged.matches("is a member of catalog catalog").count(), 63);
    assert!(
        logged.contains(
            "7 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are not logged one \
             by one"
        ),
        "{logged}"
    );
}

pub(super) const NOW: i64 = 1_791_374_400;

/// The roots of a server under `dir`.
pub(super) fn roots_in(dir: &Path) -> crate::Roots {
    let decided = |name: &str| crate::roots::Decided {
        path: dir.join(name),
        source: crate::roots::Source::Flag,
    };
    crate::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// A start of a server over `dir` that takes catalog zones: its pointer of what runs, and its
/// manager, with the serial witness open and the recovery done.
pub(super) fn started(dir: &Path, now: i64) -> (Arc<crate::Live>, Arc<crate::ConfigManager>) {
    let live = Arc::new(crate::Live::starting());
    let manager = crate::ConfigManager::open(&roots_in(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    (live, Arc::new(manager))
}

/// Write `text` as the file `path` of the config root under `dir`, by hand.
fn by_hand(dir: &Path, path: &str, text: &str) {
    let file = dir.join("config").join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

/// A pass over the config root of `manager`, as the watcher makes, which takes every edit.
fn reconciled(manager: &Arc<crate::ConfigManager>, now: i64) {
    let done = crate::watcher::Reconciler::new(Arc::clone(manager))
        .reconcile(now)
        .unwrap();
    assert!(done.refused.is_empty(), "{:?}", done.refused);
}

/// The count of the salt lines of `logged`.
fn salt_lines(logged: &str) -> usize {
    logged
        .matches("a catalog zone gave a member a salt")
        .count()
}

/// A command `name` of the API that writes each file of `files`, with `more` beside them.
pub(super) fn writing(
    name: &str,
    files: &[(String, String)],
    more: Vec<crate::command::Payload>,
) -> crate::Command {
    let mut payloads: Vec<crate::command::Payload> = files
        .iter()
        .map(|(path, text)| crate::command::Payload::CreateFile {
            path: PathBuf::from(path),
            content: text.clone(),
        })
        .collect();
    payloads.extend(more);
    crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: crate::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        revision: None,
        payload: crate::command::Payload::Batch(payloads),
    }
}

/// A server that runs over `dir`, with its first revision.
fn running(dir: &Path) -> Arc<crate::ConfigManager> {
    crate::prepare(&roots_in(dir)).unwrap();
    let (_live, manager) = started(dir, NOW);
    manager.adopt(NOW).unwrap();
    manager
}

/// A hand edit of a catalog zone of a server that runs: the members that take a salt log it once,
/// after the generation of the edit is active. A read of the same revision again, as a start makes
/// it, logs nothing, and nor does the recovery of a start after it. Break: log the salt at every
/// read, or at none.
#[test]
fn the_revision_that_a_change_makes_logs_the_salt() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    for (path, text) in met_at(0) {
        by_hand(dir.path(), &path, &text);
    }
    let logged = tests::logged(|| reconciled(&manager, NOW + 1));
    assert_eq!(salt_lines(&logged), 1, "{logged}");
    let revision = manager.verified_current().unwrap().unwrap();
    let logged = tests::logged(|| {
        manager.snapshot_of(revision).unwrap();
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    drop(manager);
    let logged = tests::logged(|| {
        let (_live, again) = started(dir.path(), NOW + 10);
        again.snapshot_of(revision).unwrap();
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
}

/// The check of a change, as the routes of a dry run make it, logs no salt line, and the save of
/// the same change after it logs one. Break: log the salt in the judge of a change.
#[test]
fn a_check_logs_no_salt_and_its_save_does() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    let change = writing("add-catalog", &met_at(0), Vec::new());
    let logged = tests::logged(|| {
        let checked = manager.check(&change, false, NOW + 1);
        assert!(checked.outcome.is_ok(), "{:?}", checked.outcome);
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    let logged = tests::logged(|| {
        manager.submit(change, NOW + 2).unwrap();
    });
    assert_eq!(salt_lines(&logged), 1, "{logged}");
}

/// The grants of a change that `blocking.toml` gives, judged before its save, log no salt line,
/// and the save logs one. Break: log the salt in the judge of the grants.
#[test]
fn the_grants_of_a_change_log_no_salt_and_its_save_does() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    let blocking = crate::command::Payload::ReplaceFile {
        path: PathBuf::from(crate::blocking::FILE),
        content: String::from(
            "[[source]]\nid = \"house\"\nurl = \"https://nas.example/l.txt\"\nprivate = true\n",
        ),
    };
    let change = writing("add-catalog", &met_at(0), vec![blocking]);
    let logged = tests::logged(|| {
        let granting = manager.grants_of(&change, true, NOW + 1).unwrap();
        assert!(!granting.grants.is_empty(), "the judge ran");
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
    let logged = tests::logged(|| {
        manager.submit(change, NOW + 2).unwrap();
    });
    assert_eq!(salt_lines(&logged), 1, "{logged}");
}

/// A hand edit that the check of a hand edit refuses after the files read logs no salt line: a
/// trace of a journal of a primary under the id of a running catalog zone refuses an edit that
/// keeps it. Break: log the salt in the judge of a change.
#[test]
fn a_refused_save_logs_no_salt() {
    let dir = tempfile::tempdir().unwrap();
    let manager = running(dir.path());
    manager
        .submit(writing("add-catalog", &met_at(0), Vec::new()), NOW + 1)
        .unwrap();
    let place = dir.path().join("state").join(DIR).join("catalog");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(
        place.join(zone_store::journal::FILE),
        b"a journal of a primary",
    )
    .unwrap();
    let (meta, text) = catalog(
        "catalog",
        "catalog.invalid",
        &format!("query_from = [\"127.0.0.0/8\", \"::1/128\", \"192.0.2.53/32\"]\n{READ_BY}"),
    );
    by_hand(dir.path(), &meta, &text);
    let logged = tests::logged(|| {
        let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(NOW + 2)
            .unwrap();
        assert!(
            done.refused.iter().any(|(_, why)| why.contains("journal")),
            "{:?}",
            done.refused
        );
    });
    assert_eq!(salt_lines(&logged), 0, "{logged}");
}

/// A catalog zone renamed by a hand edit while the server runs warns when its revision is
/// published. Renamed while the server is stopped, it does not warn at the next start: the start
/// publishes over nothing, so no revision in force names the old name. Break: give the publish of
/// a running server no revision before, which the first half catches.
#[test]
fn a_rename_warns_while_the_server_runs_and_not_after_a_stop() {
    let dir = tempfile::tempdir().unwrap();
    crate::prepare(&roots_in(dir.path())).unwrap();
    let at = |name: &str| {
        let (meta, text) = catalog("catalog", name, READ_BY);
        by_hand(dir.path(), &meta, &text);
    };
    {
        let (_live, manager) = started(dir.path(), NOW);
        manager.adopt(NOW).unwrap();
        at("catalog.invalid");
        reconciled(&manager, NOW + 1);
        at("catalog2.invalid");
        let logged = tests::logged(|| reconciled(&manager, NOW + 2));
        assert_eq!(
            logged
                .matches("changed its name from catalog.invalid. to catalog2.invalid.")
                .count(),
            1,
            "{logged}"
        );
    }
    at("catalog3.invalid");
    let logged = tests::logged(|| {
        let (live, manager) = started(dir.path(), NOW + 10);
        let done = crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile_at_start(NOW + 11)
            .unwrap();
        assert!(done.refused.is_empty(), "{:?}", done.refused);
        let revision = manager.verified_current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(revision).unwrap();
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish_after(snapshot, |_| {});
                Ok::<(), crate::CommandError>(())
            })
            .unwrap();
        let catalog = live
            .load()
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "catalog")
            .map(|zone| zone.apex().to_string());
        assert_eq!(catalog.as_deref(), Some("catalog3.invalid."));
    });
    assert!(!logged.contains("changed its name"), "{logged}");
}

/// A zone of the set carries the member keys that its file writes, each `None` where the file
/// writes none, so a key written as its default (`catalog_epoch = 0`, `catalog_groups = []`) stays
/// apart from a key left out. A zone of no catalog carries none, and a catalog zone with no
/// `query_from` writes none, though it answers loopback alone.
/// Break: `keys` that fills `groups` and `epoch` as their defaults, or `with_member` left out of
/// `read_entry`.
#[test]
fn a_zone_carries_the_keys_that_its_file_writes() {
    let mut files = vec![
        catalog("cat", "cat.invalid", ""),
        catalog("cat2", "cat2.invalid", "query_from = [\"192.0.2.0/24\"]\n"),
    ];
    files.extend(primary("plain", "plain.example", "", ""));
    files.extend(primary("some", "some.example", "catalog = \"cat\"\n", ""));
    files.extend(primary(
        "zero",
        "zero.example",
        "catalog = \"cat\"\ncatalog_groups = []\ncatalog_epoch = 0\n",
        "",
    ));
    files.extend(primary(
        "all",
        "all.example",
        "catalog = \"cat\"\ncatalog_groups = [\"b\", \"a\"]\ncatalog_leaving = \"cat2\"\ncatalog_epoch = 9\n",
        "",
    ));
    let zones = set(&files).unwrap();
    let keys = |id: &str| {
        zones
            .iter()
            .find(|zone| zone.id().as_str() == id)
            .unwrap()
            .overrides()
            .member()
            .cloned()
    };
    assert_eq!(keys("plain"), None);
    let some = keys("some").unwrap();
    assert_eq!(some.catalog().as_str(), "cat");
    assert_eq!(
        (some.groups(), some.leaving(), some.epoch()),
        (None, None, None)
    );
    let zero = keys("zero").unwrap();
    assert_eq!((zero.groups(), zero.epoch()), (Some(&[][..]), Some(0)));
    let all = keys("all").unwrap();
    assert_eq!(all.groups(), Some(&["b".to_owned(), "a".to_owned()][..]));
    assert_eq!(all.leaving().map(ZoneId::as_str), Some("cat2"));
    assert_eq!(all.epoch(), Some(9));
    let query_from = |id: &str| {
        zones
            .iter()
            .find(|zone| zone.id().as_str() == id)
            .unwrap()
            .overrides()
            .query_from_written()
            .map(<[_]>::len)
    };
    assert_eq!(
        query_from("cat"),
        None,
        "the default of a catalog zone is not written"
    );
    assert_eq!(query_from("cat2"), Some(1));
}

/// The files of a catalog zone whose transfer rules are `read_by`, and of one member whose
/// `zone.toml` writes `rules`.
fn read_by(read_by: &str, rules: &str) -> Vec<(String, String)> {
    let mut files = vec![catalog("catalog", "catalog.invalid", read_by)];
    files.extend(primary(
        "example-com",
        "example.com",
        &format!("catalog = \"catalog\"\n{rules}"),
        "",
    ));
    files
}

/// A consumer that signs with one key is never taken for one that signs with another: a catalog
/// read by the key `k` from a network, and a member that takes that network for the key `j` alone,
/// warn with the key. Break: the compare by networks alone, which finds the same network on both
/// sides.
#[test]
fn a_member_that_takes_another_key_warns_with_the_key() {
    let files = read_by(
        "[[transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\nkey = [\"k.example\"]\n",
        "[[transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\nkey = [\"j.example\"]\n",
    );
    assert_eq!(
        warned(&files, ""),
        [(
            PathBuf::from("zones/example-com/zone.toml"),
            String::from(
                "zone example-com is a member of catalog catalog, and its transfer rules refuse \
                 10.0.0.0/8 with the key k.example, which can read the catalog"
            )
        )]
    );
    // A catalog of a key alone reaches any address with it.
    let any = read_by(
        "[[transfer.allow]]\nkey = [\"k.example\"]\n",
        "[[transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\nkey = [\"k.example\"]\n",
    );
    assert_eq!(
        warned(&any, "")
            .into_iter()
            .map(|(_, warning)| warning)
            .collect::<Vec<_>>(),
        [String::from(
            "zone example-com is a member of catalog catalog, and its transfer rules refuse any \
             address with the key k.example, which can read the catalog"
        )]
    );
}

/// A member that takes each consumer of its catalog gives no warning, however its rules cover the
/// key: a rule of the key with no `from`, the key from both families in two rules, or a rule with
/// no key for one family beside a rule of the key for the other. Break: the reach of the key read
/// from the networks alone, or from the rules without a key alone.
#[test]
fn a_member_that_takes_each_consumer_of_a_key_does_not_warn() {
    let keyed = "[[transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\nkey = [\"k.example\"]\n";
    let alone = "[[transfer.allow]]\nkey = [\"k.example\"]\n";
    let members = [
        (keyed, "[[transfer.allow]]\nkey = [\"k.example\"]\n"),
        (keyed, "[[transfer.allow]]\nfrom = [\"10.0.0.0/8\"]\n"),
        (
            alone,
            "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n\
             [[transfer.allow]]\nfrom = [\"::/0\"]\nkey = [\"k.example\"]\n",
        ),
        (
            alone,
            "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\nkey = [\"k.example\"]\n\
             [[transfer.allow]]\nfrom = [\"::/0\"]\nkey = [\"k.example\"]\n",
        ),
    ];
    for (catalog_rules, member) in members {
        assert_eq!(warned(&read_by(catalog_rules, member), ""), [], "{member}");
    }
    // The control: the member of the last case without its rule of IPv6.
    let half = "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\nkey = [\"k.example\"]\n";
    assert_eq!(warned(&read_by(alone, half), "").len(), 1);
}

/// A catalog zone and a member that a key alone can transfer are read: no `Unread`, and the ANAME
/// warning of the member comes from its transfers. Break: the old test of "no network".
#[test]
fn a_catalog_of_a_key_alone_is_read() {
    let alone = "[[transfer.allow]]\nkey = [\"k.example\"]\n";
    assert_eq!(warned(&read_by(alone, alone), ""), []);
}
