//! The kind `local_root` in `zone.toml`: its name, its keys and their refusals, the one local root
//! of a set, its count toward the zones of an operator, and no place in the set of zones.

use std::net::SocketAddr;
use std::time::Duration;

use super::*;
use crate::zone_defaults::ZoneDefaults;

const LOCAL_ROOT_TEXT: &str = "name = \".\"\nkind = \"local_root\"\n";

/// `zone.toml` of a local root with these lines after it, checked.
fn local(lines: &str) -> Result<ZoneMeta, ConfigError> {
    let text = format!("{LOCAL_ROOT_TEXT}{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The sources of the local root of `lines`, which reads.
fn sources_of(lines: &str) -> RootSources {
    let meta = local(lines).expect("a local root");
    let ZoneKind::LocalRoot(read) = meta.kind() else {
        panic!("a local root read as {:?}", meta.kind());
    };
    read.sources().clone()
}

/// The setting and the words of the refusal of the local root of `lines`.
fn refusal_of(lines: &str) -> (Option<String>, String) {
    let refused = local(lines).expect_err("a refusal");
    (refused.setting.clone(), refused.to_string())
}

/// The `[zones]` table of `lines`, checked.
fn defaults(lines: &str) -> ZoneDefaults {
    #[derive(serde::Deserialize)]
    struct File {
        zones: Option<raw::ZoneDefaults>,
    }
    let file: File = toml::from_str(&format!("[zones]\n{lines}")).expect("a table that parses");
    ZoneDefaults::validate(file.zones, Path::new("server.toml")).expect("a table that checks")
}

/// The parts of the files of a set, by zone.
fn parts_of<'a>(files: &'a [(String, String)]) -> BTreeMap<ZoneId, Parts<'a>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The set of `files`, assembled.
fn assembled(files: &[(String, String)]) -> Result<Zones, ConfigError> {
    assemble(
        Path::new(""),
        parts_of(files),
        Served::Upstream,
        &Catalogs::default(),
    )
}

/// The `zone.toml` of zone `id`, with `text`.
fn meta_file(id: &str, text: &str) -> (String, String) {
    (format!("{DIR}/{id}/{META}"), String::from(text))
}

/// A local root with no `primaries` takes the built-in list, in its order, and holds no
/// `records.zone`. It is on unless `enabled = false`. Break: the default of the sources an empty
/// list.
#[test]
fn a_local_root_takes_the_built_in_list() {
    let meta = local("").expect("a local root");
    assert!(meta.apex().is_root());
    assert!(!meta.has_records());
    assert!(meta.enabled());
    assert_eq!(meta.member(), None);
    let sources = sources_of("");
    assert_eq!(sources, RootSources::BuiltIn);
    let built_in: Vec<SocketAddr> = sources.iter().copied().collect();
    assert_eq!(built_in, zone::copy::ROOT_SOURCES);
    assert_eq!(MAX_SOURCES, 16);
    assert!(!local("enabled = false\n").expect("off").enabled());
}

/// `primaries` takes 1 to 16 addresses, in the form of the primaries of a secondary, in the order
/// of the file: 53 where it writes no port. Past 16, an empty list, a URL and a text that is no
/// address are refused, each naming the key. Break: the bound of a secondary, 8.
#[test]
fn the_primaries_of_a_local_root_are_checked() {
    let listed = sources_of("primaries = [\"192.0.32.132\", \"[2620:0:2d0:202::132]:5300\"]\n");
    let read: Vec<SocketAddr> = listed.iter().copied().collect();
    assert_eq!(
        read,
        [
            "192.0.32.132:53".parse::<SocketAddr>().unwrap(),
            "[2620:0:2d0:202::132]:5300".parse().unwrap(),
        ]
    );
    let list = |count: u8| {
        (1..=count)
            .map(|n| format!("\"10.0.0.{n}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let sixteen = sources_of(&format!("primaries = [{}]\n", list(16)));
    assert!(matches!(sixteen, RootSources::Listed(_)));
    assert_eq!(
        sixteen.iter().count(),
        16,
        "sixteen is the most, and it reads"
    );
    let nine = sources_of(&format!("primaries = [{}]\n", list(9)));
    assert_eq!(nine.iter().count(), 9, "more than a secondary takes");

    for (lines, key, words) in [
        (
            format!("primaries = [{}]\n", list(17)),
            "primaries",
            "holds 17 addresses, and a local root holds 16",
        ),
        (
            String::from("primaries = []\n"),
            "primaries",
            "holds no address. Write the servers to copy the root zone from, or delete \
             primaries to take the built-in list",
        ),
        (
            String::from("primaries = [\"https://user:secret@root.example/zone\"]\n"),
            "primaries[0]",
            "is a URL, and a local root asks its primaries over plain DNS",
        ),
        (
            String::from("primaries = [\"10.0.0.1\", \"root.example\"]\n"),
            "primaries[1]",
            "\"root.example\" is not an address. Write an IP address, with a port after it or left \
             out to use 53",
        ),
    ] {
        let (setting, said) = refusal_of(&lines);
        assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
        assert!(said.contains(words), "{lines}: {said}");
        assert!(!said.contains("secret"), "{said}");
    }
}

/// Each key that a local root takes none of is refused, naming the key, with the words of why.
/// No refusal sends the operator to another kind, which the root refuses. Break: each group of
/// keys left to the checks of another kind, which would take them.
#[test]
fn each_key_that_a_local_root_takes_none_of_is_refused() {
    let primary = "is a key of a primary zone, and this zone is \"local_root\". A local root copies \
                   the root zone and its serial from its sources. Delete it";
    let stub = "is a key of a stub zone, and this zone is \"local_root\". Delete it";
    let member = "is a key of a member of a catalog zone, and this zone is \"local_root\". A local \
                  root answers no client. It serves the walk of this server alone, so no catalog \
                  lists it. Delete it";
    let clamps = "a local root takes the clamps of [zones]";
    let clients = "a local root answers no client. It serves the walk of this server alone";
    for (lines, key, words) in [
        ("[update]\n", "update", primary),
        ("default_ttl = 300\n", "default_ttl", primary),
        ("ns_ttl = 300\n", "ns_ttl", primary),
        ("serial = \"increment\"\n", "serial", primary),
        ("record_expiry = false\n", "record_expiry", primary),
        ("dnssec = \"validate\"\n", "dnssec", stub),
        ("rebind_protection = true\n", "rebind_protection", stub),
        ("min_refresh = 600\n", "min_refresh", clamps),
        ("max_refresh = 86400\n", "max_refresh", clamps),
        ("min_retry = 60\n", "min_retry", clamps),
        ("max_retry = 3600\n", "max_retry", clamps),
        (
            "zonemd = \"require\"\n",
            "zonemd",
            "a local root always verifies ZONEMD",
        ),
        ("query_from = [\"127.0.0.0/8\"]\n", "query_from", clients),
        ("notify = []\n", "notify", clients),
        ("[transfer]\n", "transfer", clients),
        (
            "[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n",
            "transfer",
            clients,
        ),
        ("catalog = \"catalog\"\n", "catalog", member),
        ("catalog_groups = [\"lab\"]\n", "catalog_groups", member),
        ("catalog_leaving = \"catalog\"\n", "catalog_leaving", member),
        ("catalog_epoch = 1\n", "catalog_epoch", member),
    ] {
        let (setting, said) = refusal_of(lines);
        assert_eq!(setting.as_deref(), Some(key), "{lines}: {said}");
        assert!(said.contains(words), "{lines}: {said}");
        assert!(
            said.ends_with(". Delete it") || said.ends_with("set it in [zones]"),
            "{lines}: {said}"
        );
        assert!(!said.contains("set kind"), "{lines}: {said}");
    }
    // `notify_from` is a key of a secondary, and a local root takes no NOTIFY.
    let (setting, said) = refusal_of("notify_from = [\"192.0.2.1\"]\n");
    assert_eq!(setting.as_deref(), Some("notify_from"), "{said}");
    assert!(said.contains("is a key of a secondary zone"), "{said}");
    assert!(said.ends_with(". Delete it"), "{said}");
}

/// A local root is at the name `.` and nowhere else, and the name `.` stays refused for every
/// other kind, with the words of before. Break: the root let through whatever the kind.
#[test]
fn the_name_of_the_root_is_the_kind() {
    let (setting, said) = {
        let text = "name = \"home.arpa\"\nkind = \"local_root\"\n";
        let raw: raw::Zone = toml::from_str(text).unwrap();
        let refused = validate_meta(&raw, Path::new(META)).expect_err("not the root");
        (refused.setting.clone(), refused.to_string())
    };
    assert_eq!(setting.as_deref(), Some("name"), "{said}");
    assert!(
        said.contains("is home.arpa., and a local root is a copy of the root zone, so its name is \".\". Write name = \".\""),
        "{said}"
    );
    for kind in [
        "",
        "kind = \"primary\"\n",
        "kind = \"stub\"\n",
        "kind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n",
        "kind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n",
        "kind = \"catalog\"\n",
        "kind = \"Local_Root\"\n",
    ] {
        let text = format!("name = \".\"\n{kind}");
        let raw: raw::Zone = toml::from_str(&text).unwrap();
        let refused = validate_meta(&raw, Path::new(META)).expect_err(kind);
        assert_eq!(
            refused.setting.as_deref(),
            Some("name"),
            "{kind}: {refused}"
        );
        assert!(
            refused.to_string().contains(
                "is the root. A zone for the root answers every name, so nothing would be resolved"
            ),
            "{kind}: {refused}"
        );
    }
}

/// A `records.zone` or another master file beside a local root is refused, naming the file, with
/// the words of a local root. Break: the refusal of a learned stub, whose words send an operator
/// to delete `primaries`.
#[test]
fn a_master_file_beside_a_local_root_is_refused() {
    let records = "$TTL 300\n@ IN SOA a.root-servers.net. nstld.verisign-grs.com. ( 1 1800 900 604800 86400 )\n\
                   @ IN NS a.root-servers.net.\n";
    for (name, words) in [
        (
            RECORDS,
            "is here beside kind = \"local_root\" in zone.toml, and a local root copies the root \
             zone from its sources and holds no records.zone. Delete records.zone",
        ),
        (
            "more.zone",
            "is a master file, and a local root copies the root zone from its sources and holds \
             none. Delete it",
        ),
    ] {
        let files = vec![
            meta_file("root", LOCAL_ROOT_TEXT),
            (format!("{DIR}/root/{name}"), String::from(records)),
        ];
        let refused = assembled(&files).expect_err(name);
        assert!(
            refused.file.ends_with(Path::new(name)),
            "{name}: {}",
            refused.file.display()
        );
        assert!(refused.to_string().contains(words), "{name}: {refused}");
    }
}

/// A local root is read and checked with the set and has no place in it: no zone of the set is
/// at its id or at the root, and the set is the one without it. Break: the local root compiled
/// into the set.
#[test]
fn a_local_root_has_no_place_in_the_set() {
    let primary = meta_file("home-arpa", "name = \"home.arpa\"\n");
    let records = (
        format!("{DIR}/home-arpa/{RECORDS}"),
        String::from(
            "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 7 3600 600 604800 300 )\n\
             @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n",
        ),
    );
    let without = assembled(&[primary.clone(), records.clone()]).expect("a set");
    let with = assembled(&[primary, records, meta_file("root", LOCAL_ROOT_TEXT)]).expect("a set");
    assert_eq!(with.len(), without.len());
    assert!(with.iter().all(|zone| zone.id().as_str() != "root"));
    assert!(with.iter().all(|zone| !zone.apex().is_root()));
    let alone = assembled(&[meta_file("root", LOCAL_ROOT_TEXT)]).expect("a local root alone");
    assert_eq!(alone.len(), assembled(&[]).expect("no zone").len());
}

/// A set holds one local root. A second one, under another id, is refused, naming `kind` of the
/// `zone.toml` of the second in the order of the ids, and the words name both ids. Each reader of
/// a set refuses it: the set and `local_root_in`. A local root turned off counts too. Break: the
/// first local root kept and the second dropped.
#[test]
fn a_second_local_root_is_refused() {
    for second in [
        LOCAL_ROOT_TEXT,
        "name = \".\"\nkind = \"local_root\"\nenabled = false\n",
    ] {
        let files = vec![
            meta_file("root", LOCAL_ROOT_TEXT),
            meta_file("root-copy", second),
        ];
        for refused in [
            assembled(&files).expect_err("two local roots"),
            local_root_in(Path::new(""), &parts_of(&files), &ZoneDefaults::default())
                .expect_err("two local roots"),
        ] {
            assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
            assert_eq!(refused.file, Path::new(DIR).join("root-copy").join(META));
            assert!(
                refused.to_string().contains(
                    "is \"local_root\" in zone root-copy, and zone root is a local root too. A \
                     server keeps one copy of the root zone. Delete one of the two"
                ),
                "{refused}"
            );
        }
    }
}

/// A local root counts toward the zones of an operator: `MAX_ZONES` zones with the local root
/// among them pass, and one more is refused, naming the limit. Break: the local root left out of
/// the count, as a stub is.
#[test]
fn a_local_root_counts_toward_the_zones_of_an_operator() {
    let files_of = |count: usize| -> Vec<(String, String)> {
        (0..count)
            .map(|at| {
                meta_file(
                    &format!("zone-{at}"),
                    &format!(
                        "name = \"z{at}.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n"
                    ),
                )
            })
            .chain(std::iter::once(meta_file("root", LOCAL_ROOT_TEXT)))
            .collect()
    };
    assembled(&files_of(zone::MAX_ZONES - 1)).expect("the most zones");
    let refused = assembled(&files_of(zone::MAX_ZONES)).expect_err("one zone past the limit");
    assert!(
        refused.to_string().contains(&zone::MAX_ZONES.to_string())
            && refused
                .to_string()
                .contains(&(zone::MAX_ZONES + 1).to_string()),
        "{refused}"
    );
}

/// `local_root_in` gives the local root of a set with its id, whether it is on, its sources and
/// the clamps of `[zones]`, and none for a set without one. A secondary is not a local root, and
/// a local root is not a secondary. Break: the bounds of the default table in place of those of
/// the table of the set.
#[test]
fn the_local_root_of_a_set_takes_the_clamps_of_zones() {
    let files = vec![
        meta_file(
            "root",
            "name = \".\"\nkind = \"local_root\"\nenabled = false\nprimaries = [\"192.0.32.132\"]\n",
        ),
        meta_file(
            "corp",
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n",
        ),
    ];
    let table =
        defaults("min_refresh = 120\nmax_refresh = 7200\nmin_retry = 20\nmax_retry = 600\n");
    let found = local_root_in(Path::new(""), &parts_of(&files), &table)
        .expect("a set")
        .expect("a local root");
    assert_eq!(found.id().as_str(), "root");
    assert!(!found.enabled());
    let sources: Vec<SocketAddr> = found.sources().iter().copied().collect();
    assert_eq!(sources, ["192.0.32.132:53".parse::<SocketAddr>().unwrap()]);
    assert_eq!(
        found.bounds(),
        zone::copy::CopyBounds::new(
            Duration::from_secs(120),
            Duration::from_secs(7200),
            Duration::from_secs(20),
            Duration::from_secs(600),
        )
        .expect("bounds in order")
    );
    assert_ne!(found.bounds(), zone::copy::CopyBounds::DEFAULT);
    let secondaries =
        secondaries_in(Path::new(""), &parts_of(&files), &table).expect("the secondaries");
    let ids: Vec<&str> = secondaries.iter().map(|zone| zone.id().as_str()).collect();
    assert_eq!(ids, ["corp"]);
    let none = vec![files[1].clone()];
    assert_eq!(
        local_root_in(Path::new(""), &parts_of(&none), &table).expect("a set"),
        None
    );
}

/// `local_root_ids` gives the id of each `zone.toml` that says `kind = "local_root"`, in the order
/// of the ids, and no other kind and no file that does not read. Break: a text that does not read
/// taken for a local root.
#[test]
fn the_ids_of_the_local_roots_come_from_the_kind() {
    let files = vec![
        meta_file("root-b", LOCAL_ROOT_TEXT),
        meta_file("root-a", LOCAL_ROOT_TEXT),
        meta_file("home-arpa", "name = \"home.arpa\"\n"),
        meta_file("broken", "kind = \"local_root\"\nname = \n"),
    ];
    let ids: Vec<String> = local_root_ids(&parts_of(&files))
        .iter()
        .map(|id| id.as_str().to_string())
        .collect();
    assert_eq!(ids, ["root-a", "root-b"]);
}

/// A command that reads the files of one zone refuses a local root, naming `kind`, as no file
/// holds its records. Break: the local root read as a zone with no records.
#[test]
fn a_command_on_the_files_of_a_local_root_is_refused() {
    let files = vec![meta_file("root", LOCAL_ROOT_TEXT)];
    let parts = parts_of(&files);
    let id = ZoneId::new("root").unwrap();
    let held = parts.get(&id).expect("the local root");
    for refused in [
        one(Path::new(""), &id, held).expect_err("no records"),
        document_of(Path::new(""), &id, held).expect_err("no records"),
    ] {
        assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
        assert!(
            refused.to_string().contains(
                "is \"local_root\". A local root holds a copy of the root zone for the walk of \
                 this server, and no file holds its records, so this command has nothing to read"
            ),
            "{refused}"
        );
    }
}

/// `tadoru config validate` of the folder of a local root refuses the kind, naming `kind`, as the
/// write path of this build does, with the one way out, and names a fault of its files first.
/// Break: the refusal of the kind taken out of the check of one zone.
#[test]
fn the_check_of_one_zone_refuses_a_local_root() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("root");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), LOCAL_ROOT_TEXT).unwrap();
    let refused = check_one(&directory).expect_err("a local root");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused.to_string().contains(
            "is \"local_root\", a kind of zone that this build reads and does not serve yet. \
             Delete the zone, and the walk asks the root servers"
        ),
        "{refused}"
    );
    assert!(!refused.to_string().contains("primary"), "{refused}");
    std::fs::write(
        directory.join(META),
        format!("{LOCAL_ROOT_TEXT}serial = \"increment\"\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a key of a primary");
    assert_eq!(refused.setting.as_deref(), Some("serial"), "{refused}");
}

/// The check of the set that a restore makes active refuses a local root, naming `kind` of its
/// `zone.toml`, before anything is replaced. A generation of the history keeps it, which the
/// judge of a rollback refuses. Break: the refusal of the kind taken out of the check of a set.
#[test]
fn the_check_of_a_restored_set_refuses_a_local_root() {
    let meta = format!("{DIR}/root/{META}");
    let files = [
        ("node.toml", ""),
        ("server.toml", ""),
        (meta.as_str(), LOCAL_ROOT_TEXT),
    ];
    let root = Path::new("/staged");
    let refused = crate::check_set_of_running(root, &files).expect_err("a local root");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert_eq!(refused.file, root.join(&meta));
    assert!(refused.to_string().contains("\"local_root\""), "{refused}");
    crate::check_set_of_history(root, &files).expect("a local root in the history");
}
