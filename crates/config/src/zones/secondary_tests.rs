//! The kind `secondary` in `zone.toml`: its keys, its refusals, the bounds of its timers beside
//! `[zones]`, and the zone that it compiles to.

use std::time::Duration;

use super::*;
use crate::zone_defaults::ZoneDefaults;

const SECONDARY_TEXT: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";

/// `zone.toml` of a secondary at `corp.example` with these lines after it, checked.
fn secondary(lines: &str) -> Result<ZoneMeta, ConfigError> {
    let text = format!("{SECONDARY_TEXT}{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// `zone.toml` of `corp.example` of the kind `kind` with these lines after it, checked.
fn of_kind(kind: &str, lines: &str) -> Result<ZoneMeta, ConfigError> {
    let text = format!("name = \"corp.example\"\nkind = {kind:?}\n{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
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

fn bounds(min_refresh: u64, max_refresh: u64, min_retry: u64, max_retry: u64) -> CopyBoundsOf {
    zone::copy::CopyBounds::new(
        Duration::from_secs(min_refresh),
        Duration::from_secs(max_refresh),
        Duration::from_secs(min_retry),
        Duration::from_secs(max_retry),
    )
    .expect("bounds in order")
}

type CopyBoundsOf = zone::copy::CopyBounds;

/// The bounds of the secondary of `lines` in force beside the `[zones]` of `table`, or the
/// setting that the refusal names.
fn bounds_beside(lines: &str, table: &str) -> Result<CopyBoundsOf, Option<String>> {
    let files = vec![(
        format!("{DIR}/corp/{META}"),
        format!("{SECONDARY_TEXT}{lines}"),
    )];
    let parts = parts_of(&files);
    secondaries_in(Path::new(""), &parts, &defaults(table))
        .map(|found| found.first().expect("one secondary").bounds())
        .map_err(|refused| refused.setting)
}

/// A secondary reads with its primaries, each with its port or 53, and compiles to a zone with no
/// copy: in the set, stopped `unloaded`, with no SOA that a reader of a serial takes. It counts
/// as a zone of the operator. Break: the kind read as a primary, which asks for `records.zone`.
#[test]
fn a_secondary_compiles_to_a_zone_with_no_copy() {
    let meta = secondary("").expect("a secondary");
    assert!(!meta.has_records());
    let ZoneKind::Secondary(read) = meta.kind() else {
        panic!("a secondary read as {:?}", meta.kind());
    };
    let primaries: Vec<std::net::SocketAddr> = read.primaries().iter().copied().collect();
    assert_eq!(primaries, vec!["10.0.0.53:53".parse().unwrap()]);
    let two = of_kind(
        "secondary",
        "primaries = [\"10.0.0.53\", \"[2001:db8::53]:5300\"]\n",
    );
    let ZoneKind::Secondary(two) = two.expect("two primaries").kind().clone() else {
        panic!("not a secondary");
    };
    let two: Vec<std::net::SocketAddr> = two.primaries().iter().copied().collect();
    assert_eq!(
        two,
        vec![
            "10.0.0.53:53".parse().unwrap(),
            "[2001:db8::53]:5300".parse().unwrap()
        ]
    );

    let files = vec![(format!("{DIR}/corp/{META}"), String::from(SECONDARY_TEXT))];
    let parts = parts_of(&files);
    let zones =
        assemble(Path::new(""), parts, Served::Upstream, &Catalogs::default()).expect("a set");
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == "corp")
        .expect("the secondary is in the set");
    assert_eq!(zone.held_soa(), None);
    assert_eq!(zone.stopped(), Some(Zone::UNLOADED));
    assert_eq!(zone.origin(), zone::Origin::Operator);
    assert!(zone.enabled());
    // The control: a primary beside it holds its SOA.
    let files = vec![
        (format!("{DIR}/corp/{META}"), String::from(SECONDARY_TEXT)),
        (
            format!("{DIR}/home-arpa/{META}"),
            String::from("name = \"home.arpa\"\n"),
        ),
        (
            format!("{DIR}/home-arpa/{RECORDS}"),
            String::from(
                "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 7 3600 600 604800 300 )\n\
                 @ IN NS ns.home.arpa.\nns IN A 192.168.1.2\n",
            ),
        ),
    ];
    let zones = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    let primary = zones
        .iter()
        .find(|zone| zone.id().as_str() == "home-arpa")
        .expect("the primary");
    assert_eq!(
        primary.held_soa().map(|soa| soa.serial),
        Some(dns_proto::Serial::new(7))
    );
}

/// A secondary that `zone.toml` turns off is in the set, off, with its overrides of `query_from`,
/// `notify` and `[[transfer.allow]]`, which a secondary takes as a primary does. Break: the
/// overrides refused on a secondary as on a stub.
#[test]
fn a_secondary_takes_query_from_notify_and_transfer() {
    let text = format!(
        "{SECONDARY_TEXT}enabled = false\nquery_from = [\"192.168.1.0/24\"]\n\
         notify = [\"192.168.1.3\"]\n[[transfer.allow]]\nfrom = [\"192.168.1.3\"]\n"
    );
    let files = vec![(format!("{DIR}/corp/{META}"), text)];
    let zones = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == "corp")
        .expect("the secondary");
    assert!(!zone.enabled());
    assert_eq!(zone.held_soa(), None);
    let overrides = zone.overrides();
    assert!(overrides.query_from().is_some());
    assert!(overrides.notify().is_some());
    assert!(overrides.transfer().is_some());
}

/// The keys of a primary and of a stub are refused on a secondary, each naming its key with the
/// words of its kind, and the keys of a secondary on a primary and on a stub. Break: drop any key
/// of the lists of `secondary_of` or `refuse_secondary_keys`.
#[test]
fn each_key_is_held_to_its_kind() {
    let primary_keys = [
        (
            "update",
            "[update]\n[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"corp.example\"]\ntypes = [\"A\"]\n",
        ),
        ("default_ttl", "default_ttl = 300\n"),
        ("ns_ttl", "ns_ttl = 300\n"),
        ("serial", "serial = \"date\"\n"),
        ("record_expiry", "record_expiry = false\n"),
    ];
    for (key, line) in primary_keys {
        let refused = secondary(line).expect_err(key);
        assert_eq!(refused.setting.as_deref(), Some(key));
        assert!(
            refused.to_string().contains("is a key of a primary zone"),
            "{key}: {refused}"
        );
    }
    for (key, line) in [
        ("dnssec", "dnssec = \"insecure\"\n"),
        ("rebind_protection", "rebind_protection = false\n"),
    ] {
        let refused = secondary(line).expect_err(key);
        assert_eq!(refused.setting.as_deref(), Some(key));
        assert!(
            refused.to_string().contains("is a key of a stub zone"),
            "{key}: {refused}"
        );
    }
    for key in SECONDARY_KEYS {
        for kind in ["primary", "stub"] {
            let refused = of_kind(kind, &format!("{key} = 600\n")).expect_err(key);
            assert_eq!(refused.setting.as_deref(), Some(key), "{kind}");
            assert!(
                refused.to_string().contains("is a key of a secondary zone"),
                "{kind} {key}: {refused}"
            );
        }
        // The control: the key on a secondary.
        secondary(&format!("{key} = 600\n")).expect(key);
    }
}

/// `primaries` holds 1 to 8 plain addresses. None, an empty list, nine, a URL and a name are
/// refused, each naming the key. Break: the bound of 8 or the refusal of an empty list dropped.
#[test]
fn the_primaries_of_a_secondary_are_checked() {
    let refused = of_kind("secondary", "").expect_err("no primaries");
    assert_eq!(refused.setting.as_deref(), Some("primaries"));
    assert!(refused.to_string().contains("is missing"), "{refused}");
    let refused = of_kind("secondary", "primaries = []\n").expect_err("an empty list");
    assert_eq!(refused.setting.as_deref(), Some("primaries"));
    assert!(
        refused.to_string().contains("holds no address"),
        "{refused}"
    );
    let list = |count: usize| {
        let entries: Vec<String> = (1..=count).map(|at| format!("\"10.0.0.{at}\"")).collect();
        format!("primaries = [{}]\n", entries.join(", "))
    };
    of_kind("secondary", &list(8)).expect("eight primaries");
    let refused = of_kind("secondary", &list(9)).expect_err("nine primaries");
    assert_eq!(refused.setting.as_deref(), Some("primaries"));
    assert!(
        refused.to_string().contains("a secondary holds 8"),
        "{refused}"
    );
    let refused = of_kind(
        "secondary",
        "primaries = [\"https://user:secret@ns.example/dns-query\"]\n",
    )
    .expect_err("a URL");
    assert_eq!(refused.setting.as_deref(), Some("primaries[0]"));
    assert!(!refused.to_string().contains("secret"), "{refused}");
    let refused =
        of_kind("secondary", "primaries = [\"ns.example\"]\n").expect_err("a name, no address");
    assert_eq!(refused.setting.as_deref(), Some("primaries[0]"));
}

/// Each bound of a secondary in `zone.toml` at each end of its range: 60 and 2147483647 for the
/// refresh, 10 and 2147483647 for the retry, each one past refused naming its key. A pair that the
/// file writes whole is held in order. Break: the floor of the retry taken from the refresh.
#[test]
fn each_bound_of_a_zone_is_held_to_its_range() {
    let top = zone::copy::CopyBounds::HIGHEST.as_secs();
    for (key, least) in [
        ("min_refresh", 60),
        ("max_refresh", 60),
        ("min_retry", 10),
        ("max_retry", 10),
    ] {
        secondary(&format!("{key} = {least}\n")).expect(key);
        secondary(&format!("{key} = {top}\n")).expect(key);
        for past in [least - 1, top + 1] {
            let refused = secondary(&format!("{key} = {past}\n")).expect_err(key);
            assert_eq!(refused.setting.as_deref(), Some(key), "{past}");
        }
    }
    let refused =
        secondary("min_refresh = 600\nmax_refresh = 599\n").expect_err("a refresh out of order");
    assert_eq!(refused.setting.as_deref(), Some("max_refresh"));
    let refused = secondary("min_retry = 600\nmax_retry = 599\n").expect_err("out of order");
    assert_eq!(refused.setting.as_deref(), Some("max_retry"));
    // The control: a pair at one value.
    secondary("min_refresh = 600\nmax_refresh = 600\nmin_retry = 30\nmax_retry = 30\n")
        .expect("pairs at one value");
}

/// `[zones]` gives each secondary that names no bound the four keys of the table, and those of a
/// learned stub where the table writes none. A key of a zone replaces the key of `[zones]` alone,
/// and the other three still come from the table. Break: a key of the zone that replaces the
/// four, or a default of the table that is not that of a stub.
#[test]
fn a_bound_of_a_zone_replaces_the_bound_of_zones() {
    assert_eq!(
        ZoneDefaults::default().copy_bounds(),
        zone::copy::CopyBounds::DEFAULT
    );
    assert_eq!(
        bounds_beside("", ""),
        Ok(bounds(300, 86_400, 60, 3_600)),
        "the bounds of a learned stub"
    );
    let table = "min_refresh = 120\nmax_refresh = 7200\nmin_retry = 20\nmax_retry = 600\n";
    assert_eq!(bounds_beside("", table), Ok(bounds(120, 7_200, 20, 600)));
    assert_eq!(
        bounds_beside("min_refresh = 900\n", table),
        Ok(bounds(900, 7_200, 20, 600))
    );
    assert_eq!(
        bounds_beside("max_retry = 30\n", table),
        Ok(bounds(120, 7_200, 20, 30))
    );
    assert_eq!(
        bounds_beside(
            "min_refresh = 61\nmax_refresh = 62\nmin_retry = 11\nmax_retry = 12\n",
            table
        ),
        Ok(bounds(61, 62, 11, 12))
    );
}

/// A key of a zone out of order with the key of `[zones]` that it meets is refused, naming the key
/// that the zone writes, either side of the pair. Break: the refusal names the key of the table.
#[test]
fn a_bound_of_a_zone_out_of_order_with_zones_is_refused() {
    let table = "min_refresh = 600\nmax_refresh = 3600\nmin_retry = 60\nmax_retry = 600\n";
    for (lines, key) in [
        ("min_refresh = 3601\n", "min_refresh"),
        ("max_refresh = 599\n", "max_refresh"),
        ("min_retry = 601\n", "min_retry"),
        ("max_retry = 59\n", "max_retry"),
    ] {
        assert_eq!(
            bounds_beside(lines, table),
            Err(Some(String::from(key))),
            "{lines}"
        );
    }
    // The controls: the same keys at the bound of the table.
    for lines in [
        "min_refresh = 3600\n",
        "max_refresh = 600\n",
        "min_retry = 600\n",
        "max_retry = 60\n",
    ] {
        assert!(bounds_beside(lines, table).is_ok(), "{lines}");
    }
}

/// The four bounds of `[zones]` at each end and out of order, each refusal naming its key.
/// Break: an order refusal that names the lower key where the file writes both.
#[test]
fn the_bounds_of_zones_are_checked() {
    #[derive(serde::Deserialize)]
    struct File {
        zones: Option<raw::ZoneDefaults>,
    }
    let refusal = |lines: &str| {
        let file: File = toml::from_str(&format!("[zones]\n{lines}")).expect("parses");
        ZoneDefaults::validate(file.zones, Path::new("server.toml"))
            .expect_err("a refusal")
            .setting
    };
    assert_eq!(
        refusal("min_refresh = 59\n").as_deref(),
        Some("zones.min_refresh")
    );
    assert_eq!(
        refusal("min_retry = 9\n").as_deref(),
        Some("zones.min_retry")
    );
    assert_eq!(
        refusal("min_refresh = 600\nmax_refresh = 599\n").as_deref(),
        Some("zones.max_refresh")
    );
    assert_eq!(
        refusal("max_retry = 59\n").as_deref(),
        Some("zones.max_retry"),
        "below the default min_retry of 60"
    );
    assert_eq!(
        refusal("min_refresh = 86401\n").as_deref(),
        Some("zones.min_refresh"),
        "above the default max_refresh, which the table does not write"
    );
    // `GET /api/server` writes every key, and the table it writes reads back the same.
    let table =
        defaults("min_refresh = 120\nmax_refresh = 7200\nmin_retry = 20\nmax_retry = 600\n");
    let back = raw::ZoneDefaults::from(&table);
    assert_eq!(
        (
            back.min_refresh,
            back.max_refresh,
            back.min_retry,
            back.max_retry
        ),
        (Some(120), Some(7200), Some(20), Some(600))
    );
    assert_eq!(
        ZoneDefaults::validate(Some(back), Path::new("server.toml")).expect("reads back"),
        table
    );
}

/// A `records.zone` or another master file beside a secondary is refused, naming the file. Break:
/// the refusal of a learned stub, whose words send an operator to delete `primaries`.
#[test]
fn a_master_file_beside_a_secondary_is_refused() {
    let records = "$TTL 300\n@ IN SOA ns.corp.example. admin.corp.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.corp.example.\n";
    for name in [RECORDS, "more.zone"] {
        let files = vec![
            (format!("{DIR}/corp/{META}"), String::from(SECONDARY_TEXT)),
            (format!("{DIR}/corp/{name}"), String::from(records)),
        ];
        let refused = assemble(
            Path::new(""),
            parts_of(&files),
            Served::Upstream,
            &Catalogs::default(),
        )
        .expect_err(name);
        assert!(
            refused.file.ends_with(Path::new(name)),
            "{name}: {}",
            refused.file.display()
        );
        let said = refused.to_string();
        assert!(said.contains("secondary zone"), "{said}");
        assert!(!said.contains("delete primaries"), "{said}");
    }
}

/// A secondary counts toward the zones of an operator: a set of `MAX_ZONES` with secondaries in it
/// passes, and one more secondary is refused. Break: a secondary left out of the set, as a stub is.
#[test]
fn a_secondary_counts_toward_the_zones_of_an_operator() {
    let files_of = |count: usize| -> Vec<(String, String)> {
        (0..count)
            .map(|at| {
                (
                    format!("{DIR}/zone-{at}/{META}"),
                    format!(
                        "name = \"z{at}.test\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n"
                    ),
                )
            })
            .collect()
    };
    let most = files_of(zone::MAX_ZONES);
    assemble(
        Path::new(""),
        parts_of(&most),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("the most zones");
    let past = files_of(zone::MAX_ZONES + 1);
    let refused = assemble(
        Path::new(""),
        parts_of(&past),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect_err("one zone past the limit");
    assert!(
        refused.to_string().contains(&zone::MAX_ZONES.to_string()),
        "{refused}"
    );
}

/// `secondaries_in` gives each secondary of a set, in the order of the ids, and no primary or
/// stub. Break: a filter on the kind dropped.
#[test]
fn the_secondaries_of_a_set_are_listed() {
    let files = vec![
        (format!("{DIR}/b-corp/{META}"), String::from(SECONDARY_TEXT)),
        (
            format!("{DIR}/a-lab/{META}"),
            String::from(
                "name = \"lab.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.9\"]\n",
            ),
        ),
        (
            format!("{DIR}/stub/{META}"),
            String::from("name = \"stub.example\"\nkind = \"stub\"\nprimaries = [\"10.0.0.7\"]\n"),
        ),
        (
            format!("{DIR}/home-arpa/{META}"),
            String::from("name = \"home.arpa\"\n"),
        ),
    ];
    let found = secondaries_in(Path::new(""), &parts_of(&files), &ZoneDefaults::default())
        .expect("the secondaries");
    let ids: Vec<&str> = found.iter().map(|zone| zone.id().as_str()).collect();
    assert_eq!(ids, ["a-lab", "b-corp"]);
    assert_eq!(found[1].apex().to_string(), "corp.example.");
    assert_eq!(found[0].bounds(), zone::copy::CopyBounds::DEFAULT);
}

/// `secondary_ids` gives the id of each `zone.toml` that says `kind = "secondary"`, and no
/// primary, no stub and no file that does not read, which the read of its entry refuses. Break: a
/// text that does not read taken for a secondary.
#[test]
fn the_ids_of_the_secondaries_of_a_set_come_from_the_kind() {
    let files = vec![
        (format!("{DIR}/corp/{META}"), String::from(SECONDARY_TEXT)),
        (
            format!("{DIR}/stub/{META}"),
            String::from("name = \"stub.example\"\nkind = \"stub\"\nprimaries = [\"10.0.0.7\"]\n"),
        ),
        (
            format!("{DIR}/home-arpa/{META}"),
            String::from("name = \"home.arpa\"\n"),
        ),
        (
            format!("{DIR}/broken/{META}"),
            String::from("kind = \"secondary\"\nname = \n"),
        ),
    ];
    let ids = secondary_ids(&parts_of(&files));
    assert_eq!(ids, [ZoneId::new("corp").unwrap()].into_iter().collect());
}

/// Test 32. `tadoru config validate` of the folder of a secondary passes, and a fault of its files
/// is still named. Break: keep the refusal of the kind in the check of one zone.
#[test]
fn the_check_of_one_zone_takes_a_secondary() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("corp");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), SECONDARY_TEXT).unwrap();
    let checked = check_one(&directory);
    assert!(checked.is_ok(), "{checked:?}");
    std::fs::write(
        directory.join(META),
        format!("{SECONDARY_TEXT}serial = \"increment\"\n"),
    )
    .unwrap();
    let refused = check_one(&directory).expect_err("a key of a primary");
    assert_eq!(refused.setting.as_deref(), Some("serial"), "{refused}");
}

/// Test 31. The check of the set that a restore makes active takes a secondary, and a generation
/// of the history does too. A local root in the same set is still refused, naming `kind` of its
/// `zone.toml`, with its own words. Break: keep the secondary arm of the check of a set.
#[test]
fn the_check_of_a_restored_set_takes_a_secondary() {
    let meta = format!("{DIR}/corp/{META}");
    let files = [
        ("node.toml", ""),
        ("server.toml", ""),
        (meta.as_str(), SECONDARY_TEXT),
    ];
    let root = Path::new("/staged");
    let checked = crate::check_set_of_running(root, &files);
    assert!(checked.is_ok(), "{checked:?}");
    crate::check_set_of_history(root, &files).expect("a secondary in the history");
    let root_meta = format!("{DIR}/root/{META}");
    let with_root = [
        ("node.toml", ""),
        ("server.toml", ""),
        (meta.as_str(), SECONDARY_TEXT),
        (root_meta.as_str(), "name = \".\"\nkind = \"local_root\"\n"),
    ];
    let refused = crate::check_set_of_running(root, &with_root).expect_err("a local root");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert_eq!(refused.file, root.join(&root_meta));
    assert!(
        refused
            .to_string()
            .contains("the walk asks the root servers"),
        "{refused}"
    );
}

/// The zone of the `zone.toml` of the secondary `corp.example` with `lines` after its name and its
/// kind, as the set holds it. `lines` names the primaries.
fn compiled(lines: &str) -> Zone {
    let files = vec![(
        format!("{DIR}/corp/{META}"),
        format!("name = \"corp.example\"\nkind = \"secondary\"\n{lines}"),
    )];
    let zones = assemble(
        Path::new(""),
        parts_of(&files),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("a set");
    zones
        .iter()
        .find(|zone| zone.id().as_str() == "corp")
        .expect("the secondary")
        .clone()
}

/// `notify_from` reads on a secondary, an address and a subnet of each family, and the zone of the
/// set carries it with the primaries in their order, as `zone::Notifiers`. Without the key the zone
/// takes the list of `[zones]` (`None`), and `[]` names nobody beyond the primaries. Break: drop
/// the `with_notifiers` of the read, and the zone holds no notifiers.
#[test]
fn notify_from_reads_on_a_secondary() {
    let zone = compiled(
        "primaries = [\"10.0.0.53\", \"[2001:db8::53]:5300\"]\nnotify_from = [\"10.0.0.0/24\", \
         \"192.0.2.7\", \"2001:db8:1::/48\"]\n",
    );
    let notifiers = zone
        .overrides()
        .notifiers()
        .expect("the notifiers of a secondary");
    let primaries: Vec<String> = notifiers
        .primaries()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(primaries, ["10.0.0.53:53", "[2001:db8::53]:5300"]);
    let from: Vec<String> = notifiers
        .from()
        .expect("its own list")
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(from, ["10.0.0.0/24", "192.0.2.7", "2001:db8:1::/48"]);
    let taking = compiled("primaries = [\"10.0.0.53\"]\n");
    assert_eq!(
        taking.overrides().notifiers().map(zone::Notifiers::from),
        Some(None)
    );
    let closed = compiled("primaries = [\"10.0.0.53\"]\nnotify_from = []\n");
    assert_eq!(
        closed.overrides().notifiers().map(zone::Notifiers::from),
        Some(Some(&[][..]))
    );
}

/// `notify_from` is a key of a secondary alone: a primary, a static stub, a stub that learns its
/// servers, a catalog zone and a local root refuse it, naming it with the words of a key of a
/// secondary. The control: a secondary reads it. Break: leave it out of `refuse_secondary_keys`.
#[test]
fn notify_from_is_refused_on_every_other_kind() {
    let line = "notify_from = [\"10.0.0.0/24\"]\n";
    for (kind, more) in [
        ("primary", ""),
        ("stub", ""),
        ("stub", "primaries = [\"10.0.0.53\"]\n"),
    ] {
        let refused = of_kind(kind, &format!("{more}{line}")).expect_err(kind);
        assert_eq!(refused.setting.as_deref(), Some("notify_from"), "{kind}");
        assert!(
            refused.to_string().contains("is a key of a secondary zone"),
            "{kind}: {refused}"
        );
    }
    let text = format!("name = \"catalog.invalid\"\nkind = \"catalog\"\n{line}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    let refused = validate_meta(&raw, Path::new(META)).expect_err("a catalog zone");
    assert_eq!(refused.setting.as_deref(), Some("notify_from"));
    assert!(
        refused.to_string().contains("is a key of a secondary zone"),
        "{refused}"
    );
    secondary(line).expect("a secondary takes it");
}

/// `notify_from` holds 64 networks, and 65 are refused before any entry is read, as for
/// `query_from`. Break: no bound.
#[test]
fn notify_from_holds_64_entries() {
    let list = |count: usize| {
        let entries: Vec<String> = (0..count).map(|n| format!("\"10.{n}.0.0/16\"")).collect();
        format!("notify_from = [{}]\n", entries.join(", "))
    };
    let held = secondary(&list(64)).expect("64 networks");
    let ZoneKind::Secondary(read) = held.kind() else {
        panic!("not a secondary");
    };
    assert_eq!(read.notifiers().from().map(<[_]>::len), Some(64));
    let refused = secondary(&list(65)).expect_err("65 networks");
    assert_eq!(refused.setting.as_deref(), Some("notify_from"));
    assert!(
        refused.to_string().contains("holds 65 entries"),
        "{refused}"
    );
}

/// An entry that is no network, a network in the mapped IPv6 form, one network twice, a
/// link-local address, a link-local range and a range that holds the whole of `fe80::/10` are each
/// refused, naming `notify_from`. The control: a global IPv6 range reads. Break: the reader of
/// `notify` in place of that of `query_from`, or no check of the link-local range.
#[test]
fn notify_from_refuses_a_bad_entry() {
    for (entry, words) in [
        ("\"corp.example\"", "is not an address or a subnet"),
        (
            "\"::ffff:10.0.0.0/120\"",
            "writes an IPv4 address as an IPv6 one",
        ),
        ("\"10.0.0.0/24\", \"10.0.0.0/24\"", "is named twice"),
        ("\"fe80::53\"", "is a link-local address"),
        ("\"fe80::/64\"", "is a link-local address"),
        ("\"fe00::/7\"", "holds the whole of fe80::/10"),
        (
            "\"::/0\"",
            "holds the whole of fe80::/10. A link-local address names a different machine on \
             every link. To take every global IPv6 sender, write 2000::/3",
        ),
    ] {
        let refused = secondary(&format!("notify_from = [{entry}]\n")).expect_err(entry);
        assert_eq!(refused.setting.as_deref(), Some("notify_from"), "{entry}");
        assert!(refused.to_string().contains(words), "{entry}: {refused}");
    }
}

/// A link-local primary with no number of its link is refused, naming its place, with the words of
/// a target of `notify`: it names a different machine on every link. The control: the same
/// address with its link reads, and keeps the link. Break: take the address with no link.
#[test]
fn a_link_local_primary_needs_its_link() {
    for written in ["fe80::53", "[fe80::53]:5300"] {
        let lines = format!("primaries = [\"10.0.0.53\", \"{written}\"]\n");
        let refused = of_kind("secondary", &lines).expect_err(written);
        assert_eq!(
            refused.setting.as_deref(),
            Some("primaries[1]"),
            "{written}"
        );
        assert!(
            refused
                .to_string()
                .contains("is a link-local address with no link"),
            "{written}: {refused}"
        );
    }
    let held = of_kind("secondary", "primaries = [\"[fe80::53%2]:53\"]\n").expect("a link");
    let ZoneKind::Secondary(read) = held.kind() else {
        panic!("not a secondary");
    };
    let primaries: Vec<String> = read
        .notifiers()
        .primaries()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(primaries, ["[fe80::53%2]:53"]);
}

/// `notify_from` of `[zones]` is empty by default, reads in the forms of a zone, holds 64 networks
/// and refuses 65, naming `zones.notify_from`. The table takes it with no secondary in the set.
#[test]
fn zones_notify_from_reads_and_holds_64_entries() {
    assert!(ZoneDefaults::default().notify_from().is_empty());
    let read = defaults("notify_from = [\"10.0.0.0/24\", \"2001:db8::/64\"]\n");
    let read: Vec<String> = read.notify_from().iter().map(ToString::to_string).collect();
    assert_eq!(read, ["10.0.0.0/24", "2001:db8::/64"]);
    let entries: Vec<String> = (0..65).map(|n| format!("\"10.{n}.0.0/16\"")).collect();
    #[derive(serde::Deserialize)]
    struct File {
        zones: Option<raw::ZoneDefaults>,
    }
    let text = format!("[zones]\nnotify_from = [{}]\n", entries.join(", "));
    let file: File = toml::from_str(&text).expect("a table that parses");
    let refused =
        ZoneDefaults::validate(file.zones, Path::new("server.toml")).expect_err("65 networks");
    assert_eq!(refused.setting.as_deref(), Some("zones.notify_from"));
}
