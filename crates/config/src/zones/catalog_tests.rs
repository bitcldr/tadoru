//! The kind `catalog` in `zone.toml`: its keys, its refusals, its name, and the zone that the set
//! builds of it.

use dns_proto::{RData, RecordType, Serial};

use super::*;
use crate::zone_defaults::ZoneDefaults;

const CATALOG_TEXT: &str = "name = \"catalog.invalid\"\nkind = \"catalog\"\n";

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
fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The files of the one catalog zone `catalog` with `lines` after the name and the kind.
fn catalog_files(lines: &str) -> Vec<(String, String)> {
    vec![(
        format!("{DIR}/catalog/{META}"),
        format!("{CATALOG_TEXT}{lines}"),
    )]
}

/// The zone `catalog` of the set of `files`, built with `catalogs`.
fn built(files: &[(String, String)], catalogs: &Catalogs<'_>) -> Result<Zone, ConfigError> {
    let zones = assemble(Path::new(""), parts_of(files), Served::Upstream, catalogs)?;
    Ok(zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .expect("the catalog zone is in the set")
        .clone())
}

/// The lookup of a witness whose one row, of `catalog.invalid`, holds the serial `serial` and the
/// digest of the build with no member at that serial with the refresh and the retry of `timers`.
pub(crate) fn row_at(
    serial: u32,
    (refresh, retry): (u32, u32),
) -> impl Fn(&Name<'_>) -> Option<zone::Witnessed> {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let timers = zone::catalog::Timers::new(refresh, retry);
    let id = ZoneId::new("catalog").unwrap();
    let build = zone::catalog::build(id, apex.clone(), &[], Serial::new(serial), timers).unwrap();
    let row = zone::Witnessed::new(
        Serial::new(serial),
        Serial::new(serial),
        Some(build.digest()),
        zone::ContentDigest::VERSION,
        zone::RowState::Served,
    )
    .unwrap();
    move |asked| (asked.wire().to_ascii_lowercase() == apex.wire()).then_some(row)
}

/// The refresh and the retry of the built-in `[zones]`.
pub(crate) const BUILT_IN: (u32, u32) = (3600, 900);

/// `zone.toml` of `corp.example` of the kind `kind`, with the keys that the kind needs where
/// `lines` writes none of them, and `lines`, judged as the read of a zone judges its file: its keys
/// by kind, then the values that win over `[zones]`. The setting of a refusal and its words.
fn judged(kind: &str, lines: &str) -> Result<(), (Option<String>, String)> {
    let needs = match kind {
        "secondary" if !lines.contains("primaries") => "primaries = [\"10.0.0.53\"]\n",
        _ => "",
    };
    let text = format!("name = \"corp.example\"\nkind = {kind:?}\n{needs}{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    let meta = Path::new(META);
    validate_meta(&raw, meta)
        .and_then(|checked| overrides_of(&raw, &checked, meta))
        .map(|_| ())
        .map_err(|refused| (refused.setting.clone(), refused.to_string()))
}

/// A catalog zone compiles to the build of `zone::catalog::build` with no member: the SOA of
/// `invalid.` at the serial of the row of its apex, with the timers of `[zones]`, an expire of
/// 28 days and a minimum of 0, the NS set `invalid.`, and the version `"2"`, each at lifetime 0. It
/// reads back as a catalog with no member, and it is a zone of the operator. Break: build the zone
/// at a serial that ignores the row, or with the timers of the built-in `[zones]`.
#[test]
fn a_catalog_compiles_to_its_build_with_no_member() {
    let table = defaults("refresh = 7200\nretry = 1800\n");
    let rows = row_at(2_026_113_001, (7200, 1800));
    let catalogs = Catalogs::of(&table).with_rows(&rows);
    let zone = built(&catalog_files(""), &catalogs).expect("a catalog");
    let soa = zone.held_soa().expect("a catalog holds its SOA");
    let invalid = Name::from_text("invalid.").unwrap();
    assert_eq!(
        (&soa.mname, &soa.rname, soa.serial.value()),
        (&invalid, &invalid, 2_026_113_001)
    );
    assert_eq!(
        (soa.refresh, soa.retry, soa.expire, soa.minimum),
        (7200, 1800, 2_419_200, 0)
    );
    assert_eq!(zone.origin(), zone::Origin::Operator);
    assert!(zone.enabled());
    let read = zone::catalog::Catalog::read(&zone).expect("the build reads as a catalog");
    assert_eq!(read.members(), []);
    assert_eq!(read.serial(), Serial::new(2_026_113_001));
    // The same records as the build of the zone crate itself, every one at lifetime 0.
    let apex = Name::from_text("catalog.invalid").unwrap();
    let expected = zone::catalog::build(
        ZoneId::new("catalog").unwrap(),
        apex.clone(),
        &[],
        Serial::new(2_026_113_001),
        zone::catalog::Timers::new(7200, 1800),
    )
    .unwrap();
    let sorted = |zone: &Zone| {
        let mut records: Vec<_> = zone.holds().cloned().collect();
        records.sort_by_key(|record| format!("{record:?}"));
        records
    };
    let held = sorted(&zone);
    assert_eq!(held, sorted(&expected));
    assert!(
        held.iter().all(|record| record.ttl.seconds() == 0),
        "{held:?}"
    );
    let ns: Vec<_> = held
        .iter()
        .filter(|record| record.rdata.record_type() == RecordType::NS)
        .collect();
    assert!(
        matches!(ns.as_slice(), [record] if record.name == apex && record.rdata == RData::Ns(invalid.clone())),
        "{ns:?}"
    );
    let version = Name::from_text("version.catalog.invalid").unwrap();
    assert!(
        held.iter()
            .any(|record| record.name == version && record.rdata.record_type() == RecordType::TXT),
        "{held:?}"
    );
}

/// The serial of a catalog zone is the serial of the row of its apex, where it has one: a row of
/// 1, of 2^31 and of 2^32 - 1 each gives its own serial, and the time never stands in for it. With
/// no row, and with no witness, it is the seconds since 1970 of `serial_without_row`. Break: take
/// the seconds where a row exists, or a serial of 0 where none does.
#[test]
fn a_catalog_takes_the_serial_of_its_row_and_else_the_seconds() {
    let table = ZoneDefaults::default();
    for serial in [1, 1 << 31, u32::MAX] {
        let rows = row_at(serial, BUILT_IN);
        let zone = built(&catalog_files(""), &Catalogs::of(&table).with_rows(&rows)).unwrap();
        assert_eq!(zone.held_soa().unwrap().serial, Serial::new(serial));
    }
    // A row of another apex is no row of this one.
    let five = row_at(5, BUILT_IN)(&Name::from_text("catalog.invalid").unwrap());
    let other = |apex: &Name<'_>| five.filter(|_| apex.label_count() == 1);
    let before = serial_without_row().value();
    let zone = built(&catalog_files(""), &Catalogs::of(&table).with_rows(&other)).unwrap();
    let after = serial_without_row().value();
    let serial = zone.held_soa().unwrap().serial.value();
    assert!(
        before <= serial && serial <= after,
        "{before} {serial} {after}"
    );
    let zone = built(&catalog_files(""), &Catalogs::of(&table)).unwrap();
    let serial = zone.held_soa().unwrap().serial.value();
    assert!(serial >= before && serial > 1_700_000_000, "{serial}");
}

/// The expire of the SOA is the larger of 28 days and the refresh plus the retry: a refresh and a
/// retry of 2,000,000 and 1,000,000 seconds, which pass 28 days together and not alone, give
/// 3,000,000. Break: an expire of 28 days whatever the timers.
#[test]
fn a_refresh_and_a_retry_above_28_days_together_give_the_expire() {
    let table = defaults("refresh = 2000000\nretry = 1000000\nexpire = 3000000\n");
    let zone = built(&catalog_files(""), &Catalogs::of(&table)).unwrap();
    let soa = zone.held_soa().unwrap();
    assert_eq!(
        (soa.refresh, soa.retry, soa.expire),
        (2_000_000, 1_000_000, 3_000_000)
    );
    // The control: timers below 28 days together give 28 days.
    let table = defaults("refresh = 1209600\nretry = 1209599\nexpire = 2419199\n");
    let zone = built(&catalog_files(""), &Catalogs::of(&table)).unwrap();
    assert_eq!(zone.held_soa().unwrap().expire, 2_419_200);
    let table = defaults("refresh = 1209600\nretry = 1209601\nexpire = 2419201\n");
    let zone = built(&catalog_files(""), &Catalogs::of(&table)).unwrap();
    assert_eq!(zone.held_soa().unwrap().expire, 2_419_201);
}

/// Each key of `zone.toml` on each kind: the catalog takes `enabled`, `query_from`, `notify` and
/// `[[transfer.allow]]`, and refuses the keys of a primary, of a stub and of a secondary with the
/// words of their kinds. The other kinds keep what they took before the catalog came. Break: drop
/// a key of the refusals of `catalog_of`, or let a catalog refuse a key of its own.
#[test]
fn each_key_is_held_to_its_kind() {
    const PRIMARY: &str = "is a key of a primary zone";
    const STUB: &str = "is a key of a stub zone";
    const COPIER: &str = "is a key of a stub or a secondary zone";
    const SECONDARY: &str = "is a key of a secondary zone";
    let update = "[update]\n[[update.allow]]\nfrom = [\"192.168.1.2\"]\nnames = [\"corp.example\"]\n\
                  types = [\"A\"]\n";
    let transfer = "[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n";
    // Each key, and for the kinds primary, stub, secondary and catalog in that order, `None`
    // where the kind takes it, or the words of the refusal on the catalog.
    let keys: [(&str, &str, [bool; 4], Option<&str>); 18] = [
        (
            "enabled",
            "enabled = false\n",
            [true, true, true, true],
            None,
        ),
        (
            "query_from",
            "query_from = [\"10.0.0.0/8\"]\n",
            [true, false, true, true],
            None,
        ),
        (
            "notify",
            "notify = [\"192.0.2.53\"]\n",
            [true, false, true, true],
            None,
        ),
        ("transfer.allow", transfer, [true, false, true, true], None),
        ("update", update, [true, false, false, false], Some(PRIMARY)),
        (
            "default_ttl",
            "default_ttl = 300\n",
            [true, false, false, false],
            Some(PRIMARY),
        ),
        (
            "ns_ttl",
            "ns_ttl = 300\n",
            [true, false, false, false],
            Some(PRIMARY),
        ),
        (
            "serial",
            "serial = \"date\"\n",
            [true, false, false, false],
            Some(PRIMARY),
        ),
        (
            "record_expiry",
            "record_expiry = false\n",
            [true, false, false, false],
            Some(PRIMARY),
        ),
        (
            "primaries",
            "primaries = [\"10.0.0.53\"]\n",
            [false, true, true, false],
            Some(COPIER),
        ),
        (
            "dnssec",
            "dnssec = \"insecure\"\n",
            [false, true, false, false],
            Some(STUB),
        ),
        (
            "rebind_protection",
            "rebind_protection = false\n",
            [false, true, false, false],
            Some(STUB),
        ),
        (
            "min_refresh",
            "min_refresh = 600\n",
            [false, false, true, false],
            Some(SECONDARY),
        ),
        (
            "max_refresh",
            "max_refresh = 600\n",
            [false, false, true, false],
            Some(SECONDARY),
        ),
        (
            "min_retry",
            "min_retry = 600\n",
            [false, false, true, false],
            Some(SECONDARY),
        ),
        (
            "max_retry",
            "max_retry = 600\n",
            [false, false, true, false],
            Some(SECONDARY),
        ),
        (
            "zonemd",
            "zonemd = \"verify\"\n",
            [false, false, true, false],
            Some(SECONDARY),
        ),
        ("transfer", "[transfer]\n", [true, false, true, true], None),
    ];
    for (key, line, takes, words) in keys {
        for (kind, takes) in ["primary", "stub", "secondary", "catalog"]
            .into_iter()
            .zip(takes)
        {
            let outcome = judged(kind, line);
            if takes {
                assert_eq!(outcome, Ok(()), "{kind} {key}");
                continue;
            }
            let (setting, text) = outcome.expect_err(&format!("{kind} refuses {key}"));
            let setting = setting.unwrap_or_default();
            assert!(
                key.starts_with(&setting) && !setting.is_empty(),
                "{kind} {key}: {setting}"
            );
            if kind == "catalog" {
                let words = words.expect("words for each key that a catalog refuses");
                assert!(text.contains(words), "{key}: {text}");
                assert!(text.contains("this zone is \"catalog\""), "{key}: {text}");
            }
        }
    }
    // A kind that is none of the five names the five.
    let (setting, text) = judged("catalogue", "").expect_err("no such kind");
    assert_eq!(setting.as_deref(), Some("kind"));
    assert!(
        text.contains("\"primary\", \"stub\", \"secondary\", \"catalog\" and \"local_root\""),
        "{text}"
    );
}

/// A catalog zone whose file writes no `query_from` answers loopback alone, `127.0.0.0/8` and
/// `::1/128`, not the `query_from` of `[zones]`. A `query_from` of its file takes the place of
/// that, 64 entries at most. The control: a primary with no `query_from` takes the one of
/// `[zones]`. Break: no default for a catalog, which takes the networks of `[zones]`.
#[test]
fn a_catalog_answers_loopback_alone_unless_it_writes_query_from() {
    let loopback: Vec<IpNet> = ["127.0.0.0/8", "::1/128"]
        .iter()
        .map(|text| IpNet::parse(text).unwrap())
        .collect();
    let zone = built(&catalog_files(""), &Catalogs::default()).unwrap();
    assert_eq!(zone.overrides().query_from(), Some(loopback.as_slice()));
    let zone = built(
        &catalog_files("query_from = [\"192.0.2.53/32\", \"::1/128\"]\n"),
        &Catalogs::default(),
    )
    .unwrap();
    let written: Vec<IpNet> = ["192.0.2.53/32", "::1/128"]
        .iter()
        .map(|text| IpNet::parse(text).unwrap())
        .collect();
    assert_eq!(zone.overrides().query_from(), Some(written.as_slice()));
    // Its `notify` and its rules of transfer stand as a primary's do.
    let zone = built(
        &catalog_files("notify = [\"192.0.2.53\"]\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n"),
        &Catalogs::default(),
    )
    .unwrap();
    assert!(zone.overrides().notify().is_some());
    assert!(zone.overrides().transfer().is_some());
    let entries: Vec<String> = (0..65).map(|at| format!("\"10.0.{at}.0/24\"")).collect();
    let past = format!("query_from = [{}]\n", entries.join(", "));
    let refused = built(&catalog_files(&past), &Catalogs::default()).expect_err("65 entries");
    assert_eq!(refused.setting.as_deref(), Some("query_from"));
    let most = format!("query_from = [{}]\n", entries[..64].join(", "));
    built(&catalog_files(&most), &Catalogs::default()).expect("64 entries");
    // The control: a primary with no `query_from` leaves it to `[zones]`.
    let (setting, _) =
        judged("catalog", "").map_or_else(|refused| refused, |()| (None, String::new()));
    assert_eq!(setting, None);
    let raw: raw::Zone = toml::from_str("name = \"corp.example\"\n").unwrap();
    let checked = validate_meta(&raw, Path::new(META)).unwrap();
    let overrides = overrides_of(&raw, &checked, Path::new(META)).unwrap();
    assert_eq!(overrides.query_from(), None);
}

/// A catalog zone that `zone.toml` turns off is in the set, built and off, as a primary that is
/// off is. Break: the build drops `enabled`.
#[test]
fn a_catalog_that_is_off_is_built_and_off() {
    let zone = built(&catalog_files("enabled = false\n"), &Catalogs::default()).unwrap();
    assert!(!zone.enabled());
    assert!(zone.held_soa().is_some());
}

/// A `records.zone` beside a catalog zone is refused, naming the file, because the server builds
/// its records. So is another master file. The control: `zone.toml` alone builds. Break: read the
/// records of the file as those of a primary.
#[test]
fn a_master_file_beside_a_catalog_is_refused() {
    let records = "$TTL 0\n@ IN SOA invalid. invalid. ( 1 3600 600 2419200 0 )\n@ IN NS invalid.\n";
    for name in [RECORDS, "hosts.zone"] {
        let mut files = catalog_files("");
        files.push((format!("{DIR}/catalog/{name}"), String::from(records)));
        if name != RECORDS {
            files.push((format!("{DIR}/catalog/{RECORDS}"), String::from(records)));
        }
        let refused = built(&files, &Catalogs::default()).expect_err(name);
        assert_eq!(refused.setting.as_deref(), Some("zones"), "{name}");
        assert!(
            refused
                .to_string()
                .contains(&format!("{DIR}/catalog/{RECORDS}"))
                && refused
                    .to_string()
                    .contains("builds the records of a catalog zone"),
            "{name}: {refused}"
        );
        // A master file alone, with no records.zone, is refused by its own name.
        let mut alone = catalog_files("");
        alone.push((format!("{DIR}/catalog/{name}"), String::from(records)));
        let refused = built(&alone, &Catalogs::default()).expect_err(name);
        assert!(
            refused
                .to_string()
                .contains(&format!("{DIR}/catalog/{name}")),
            "{name}: {refused}"
        );
    }
    built(&catalog_files(""), &Catalogs::default()).expect("zone.toml alone");
}

/// The name of `octets` octets in wire form, of labels of 63 octets and one shorter label.
fn name_of(octets: usize) -> String {
    let mut left = octets - 1;
    let mut labels = Vec::new();
    while left > 64 {
        labels.push("a".repeat(63));
        left -= 64;
    }
    labels.push("b".repeat(left - 1));
    labels.join(".")
}

/// The name of a catalog zone holds at most 234 octets in wire form: 235 is refused, naming
/// `name`, and 234 builds. The same 235 octets are a name for a primary. The root and a wildcard
/// name are refused for a catalog, and the bound is the one of the build of the zone crate. Break:
/// a bound of 235, or no refusal of a wildcard, which the build then refuses with the words of a
/// cut at a wildcard.
#[test]
fn the_name_of_a_catalog_is_bounded() {
    let long = name_of(MAX_APEX);
    let longer = name_of(MAX_APEX + 1);
    assert_eq!(Name::from_text(&long).unwrap().wire_len(), 234);
    assert_eq!(Name::from_text(&longer).unwrap().wire_len(), 235);
    let named = |name: &str, kind: &str| {
        let text = format!("name = {name:?}\nkind = {kind:?}\n");
        validate_meta(&toml::from_str(&text).unwrap(), Path::new(META))
    };
    let refused = named(&longer, "catalog").expect_err("235 octets");
    assert_eq!(refused.setting.as_deref(), Some("name"));
    assert!(refused.to_string().contains("235 octets"), "{refused}");
    named(&long, "catalog").expect("234 octets");
    named(&longer, "primary").expect("235 octets name a primary");
    let files = vec![(
        format!("{DIR}/catalog/{META}"),
        format!("name = {long:?}\nkind = \"catalog\"\n"),
    )];
    built(&files, &Catalogs::default()).expect("a catalog of 234 octets builds");
    // The bound is the one of the build itself.
    let build = |name: &str| {
        zone::catalog::build(
            ZoneId::new("catalog").unwrap(),
            Name::from_text(name).unwrap(),
            &[],
            Serial::new(1),
            zone::catalog::Timers::new(3600, 900),
        )
    };
    assert!(build(&long).is_ok());
    assert!(matches!(
        build(&longer),
        Err(zone::catalog::BuildError::Apex { .. })
    ));

    let refused = named(".", "catalog").expect_err("the root");
    assert_eq!(refused.setting.as_deref(), Some("name"));
    assert!(refused.to_string().contains("is the root"), "{refused}");
    let refused = named("*.catalog.invalid", "catalog").expect_err("a wildcard");
    assert_eq!(refused.setting.as_deref(), Some("name"));
    assert!(
        refused.to_string().contains("is a wildcard name"),
        "{refused}"
    );
    // The control: a wildcard label below the first is a name, and a reserved name is refused
    // for a catalog as for every kind.
    named("a.*.catalog.invalid", "catalog").expect("a star inside the name");
    let refused = named("catalog.localhost", "catalog").expect_err("a reserved name");
    assert!(refused.to_string().contains("localhost"), "{refused}");
}

/// A catalog zone counts toward the zones of an operator, as a primary does: 200 pass and 201
/// are refused. The count is the rule of the set of the zone crate. Break: leave the catalog out of
/// the set, which every test of the build then meets first. The early stop of the budget of the
/// files at a catalog is not tested: a catalog of 3 records cannot reach it.
#[test]
fn a_catalog_counts_toward_the_zones_of_an_operator() {
    let mut most: Vec<(String, String)> = (0..zone::MAX_ZONES - 1)
        .map(|at| {
            (
                format!("{DIR}/c{at}/{META}"),
                format!("name = \"c{at}.invalid\"\nkind = \"catalog\"\n"),
            )
        })
        .collect();
    most.extend(catalog_files(""));
    assemble(
        Path::new(""),
        parts_of(&most),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect("the most zones");
    most.push((
        format!("{DIR}/past/{META}"),
        String::from("name = \"past.invalid\"\nkind = \"catalog\"\n"),
    ));
    let refused = assemble(
        Path::new(""),
        parts_of(&most),
        Served::Upstream,
        &Catalogs::default(),
    )
    .expect_err("one zone past the most");
    assert!(
        refused.to_string().contains(&zone::MAX_ZONES.to_string()),
        "{refused}"
    );
}

/// The check of one zone, `tadoru config validate zones/<id>`, refuses a catalog zone that reads,
/// as this build serves none, and names a fault of its files first. Break: let the check of one
/// zone take a catalog zone.
#[test]
fn the_check_of_one_zone_refuses_a_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join(DIR).join("catalog");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), CATALOG_TEXT).unwrap();
    let refused = check_one(&directory).expect_err("a catalog zone");
    assert_eq!(refused.setting.as_deref(), Some("kind"));
    assert!(
        refused
            .to_string()
            .contains("\"catalog\", a kind of zone that this build reads and does not serve yet"),
        "{refused}"
    );
    std::fs::write(directory.join(RECORDS), "@ 0 IN NS invalid.\n").unwrap();
    let refused = check_one(&directory).expect_err("a records.zone beside it");
    assert_eq!(refused.setting.as_deref(), Some("zones"));
    // The control: the same directory as a primary is no refusal of the kind.
    std::fs::write(directory.join(META), "name = \"catalog.invalid\"\n").unwrap();
    let refused = check_one(&directory).map_err(|refused| refused.setting);
    assert_ne!(refused, Err(Some(String::from("kind"))));
}

/// The check of a set that a restore makes active refuses a catalog zone, naming its `kind`, and
/// the check of a generation of the history takes it, whatever the time: a check of a set reads no
/// witness, so the serial of a catalog never decides a refusal there. The set builds the same
/// catalog whatever serial its rows give. Break: refuse no catalog zone in the restored set.
#[test]
fn the_check_of_a_restored_set_refuses_a_catalog() {
    let server = "[zones]\nrefresh = 3600\n";
    let files = [
        ("node.toml", ""),
        ("server.toml", server),
        ("zones/catalog/zone.toml", CATALOG_TEXT),
    ];
    let refused = crate::check_set(Path::new(""), &files).expect_err("a catalog zone");
    assert_eq!(refused.setting.as_deref(), Some("kind"));
    assert!(
        refused.to_string().contains("zones/catalog/zone.toml"),
        "{refused}"
    );
    crate::check_set_of_running(Path::new(""), &files).expect_err("a catalog zone");
    crate::check_set_of_history(Path::new(""), &files).expect("a generation of the history");
    // The control: the set without the catalog.
    crate::check_set(Path::new(""), &files[..2]).expect("no catalog zone");
    // Any serial of the rows gives the same zone but for the serial, and no refusal.
    let table = ZoneDefaults::default();
    let digest = |serial: u32| {
        let rows = row_at(serial, BUILT_IN);
        let zone = built(&catalog_files(""), &Catalogs::of(&table).with_rows(&rows))
            .expect("a catalog at any serial");
        let mut soa = zone.held_soa().unwrap().clone();
        soa.serial = Serial::new(0);
        (soa, zone.records())
    };
    let first = digest(0);
    for serial in [1, 1 << 31, (1 << 31) + 1, u32::MAX] {
        assert_eq!(digest(serial), first, "{serial}");
    }
}

/// A catalog zone below a primary counts as any zone below it does for the transfer of the
/// primary: with its `query_from` of loopback alone, it refuses the transfer to the client of the
/// rule of the primary, and the revision warns, naming the catalog. A primary below with the same
/// `query_from` warns the same way, which is the control. A catalog named outside the primary
/// does not. Break: leave a catalog out of the zones below a primary, as a zone of the set built
/// by the server.
#[test]
fn a_catalog_below_a_primary_refuses_its_transfer_past_its_query_from() {
    let primary = (
        format!("{DIR}/example-com/{META}"),
        String::from(
            "name = \"example.com\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n\
             [[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n",
        ),
    );
    let records = (
        format!("{DIR}/example-com/{RECORDS}"),
        String::from(
            "$TTL 300\n@ IN SOA ns.example.com. admin.example.com. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.com.\nns IN A 192.0.2.2\n",
        ),
    );
    let warned = |below: Vec<(String, String)>| {
        let mut files = vec![primary.clone(), records.clone()];
        files.extend(below);
        let zones = assemble(
            Path::new(""),
            parts_of(&files),
            Served::Upstream,
            &Catalogs::default(),
        )
        .expect("a set");
        crate::transfer::warnings(&ZoneDefaults::default(), &zones)
            .into_iter()
            .filter_map(|(_, warning)| match warning {
                crate::transfer::TransferWarning::PastDescendants { below, .. } => {
                    Some(below.to_string())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let catalog = vec![(
        format!("{DIR}/catalog/{META}"),
        String::from("name = \"catalog.example.com\"\nkind = \"catalog\"\n"),
    )];
    let said = warned(catalog);
    assert!(
        matches!(said.as_slice(), [one] if one.starts_with("catalog (192.0.2.53")),
        "{said:?}"
    );
    // The control: a primary below with loopback alone warns the same way.
    let lab = vec![
        (
            format!("{DIR}/lab/{META}"),
            String::from(
                "name = \"lab.example.com\"\nquery_from = [\"127.0.0.0/8\", \"::1/128\"]\n",
            ),
        ),
        (
            format!("{DIR}/lab/{RECORDS}"),
            String::from(
                "$TTL 300\n@ IN SOA ns.lab.example.com. admin.lab.example.com. ( 1 3600 600 \
                 604800 300 )\n@ IN NS ns.lab.example.com.\nns IN A 192.0.2.3\n",
            ),
        ),
    ];
    let said = warned(lab);
    assert!(
        matches!(said.as_slice(), [one] if one.starts_with("lab (192.0.2.53")),
        "{said:?}"
    );
    // A catalog named outside the primary, and one whose `query_from` holds the client, do not.
    assert_eq!(warned(catalog_files("")), Vec::<String>::new());
    let widened = vec![(
        format!("{DIR}/catalog/{META}"),
        String::from(
            "name = \"catalog.example.com\"\nkind = \"catalog\"\n\
             query_from = [\"192.0.2.53/32\", \"127.0.0.0/8\", \"::1/128\"]\n",
        ),
    )];
    assert_eq!(warned(widened), Vec::<String>::new());
}

/// The lookup of a witness whose one row, of `catalog.invalid`, holds `first`, `serial`, `digest`
/// of the version `version`, and `state`.
fn row_with(
    (first, serial): (u32, u32),
    digest: Option<zone::ContentDigest>,
    version: u16,
    state: zone::RowState,
) -> impl Fn(&Name<'_>) -> Option<zone::Witnessed> {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let (first, serial) = (Serial::new(first), Serial::new(serial));
    let row = zone::Witnessed::new(first, serial, digest, version, state).unwrap();
    move |asked| (asked.wire().to_ascii_lowercase() == apex.wire()).then_some(row)
}

/// The digest of the catalog zone with no member at `serial`, with the refresh and the retry of
/// `timers`.
fn digest_at(serial: u32, (refresh, retry): (u32, u32)) -> zone::ContentDigest {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let timers = zone::catalog::Timers::new(refresh, retry);
    let id = ZoneId::new("catalog").unwrap();
    zone::catalog::build(id, apex, &[], Serial::new(serial), timers)
        .unwrap()
        .digest()
}

/// The serial of the catalog zone with no member, built with the built-in `[zones]` over `rows`,
/// and whether its records are those of the build at that serial.
fn serial_over(rows: &dyn Fn(&Name<'_>) -> Option<zone::Witnessed>) -> (u32, bool) {
    let table = ZoneDefaults::default();
    let zone = built(&catalog_files(""), &Catalogs::of(&table).with_rows(rows)).unwrap();
    let serial = zone.held_soa().unwrap().serial.value();
    (serial, zone.digest() == digest_at(serial, BUILT_IN))
}

/// The seconds since 1970 now, as a serial.
fn seconds() -> u32 {
    serial_without_row().value()
}

/// A catalog zone whose records are those of its row keeps the serial of the row, whatever the
/// clock, a fenced row too: nothing moves. Where they differ, its build moves to the seconds since
/// 1970, and to the row plus 1 where the seconds are behind the row or exactly 2^31 from it. A
/// row with no digest, as `raise` writes it, and a digest of another version are records that
/// differ. Each moved build is the build at its new serial. Breaks: no move, a move by `increment`
/// alone, which misses the seconds, and a move to the seconds that ignores a row ahead of them.
#[test]
fn a_catalog_moves_past_a_row_whose_records_differ() {
    let (served, version) = (zone::RowState::Served, zone::ContentDigest::VERSION);
    let other = Some(digest_at(9, (7200, 1800)));
    // The records of the row: the serial of the row, served or fenced.
    let same = Some(digest_at(9, BUILT_IN));
    for state in [served, zone::RowState::Fenced] {
        assert_eq!(
            serial_over(&row_with((9, 9), same, version, state)),
            (9, true)
        );
    }
    // Other records, no digest, and a digest of another version: the seconds.
    for (digest, version) in [(other, version), (None, version), (same, version + 1)] {
        let before = seconds();
        let (serial, whole) = serial_over(&row_with((9, 9), digest, version, served));
        let after = seconds();
        assert!(
            before <= serial && serial <= after,
            "{before} {serial} {after}"
        );
        assert!(whole, "the build at its new serial");
    }
    // The seconds behind the row, and exactly 2^31 from it: the row plus 1.
    let ahead = seconds().wrapping_add(1_000_000);
    let half = seconds().wrapping_add(1 << 31);
    for serial in [ahead, half] {
        let rows = row_with((serial, serial), other, version, served);
        assert_eq!(
            serial_over(&rows),
            (serial.wrapping_add(1), true),
            "{serial}"
        );
    }
}

/// A fenced row whose records differ moves the build as a served row does, so `accept` takes the
/// serial of the build, which is ahead of the row. A row with no room past it inside the bound
/// keeps the serial of the row, which the serve gate stops at the bound. Breaks: judge a fenced
/// row as it stands, which moves nothing, and move past the bound to the row plus 1.
#[test]
fn a_fenced_row_moves_the_build_and_the_bound_keeps_it() {
    let version = zone::ContentDigest::VERSION;
    let other = Some(digest_at(9, (7200, 1800)));
    let before = seconds();
    let (serial, _) = serial_over(&row_with((9, 9), other, version, zone::RowState::Fenced));
    assert!(before <= serial && serial <= seconds(), "{before} {serial}");
    let last = (1_u32 << 31) - 1;
    let rows = row_with((0, last), other, version, zone::RowState::Served);
    assert_eq!(serial_over(&rows), (last, true));
}

/// Where the seconds are ahead of the row but 2^31 or more past its first serial, the build moves
/// to the row plus 1, the serial with the most room left, and not to the seconds, which no serial
/// of the apex may take. Break: move to the seconds wherever they are ahead of the row, whatever
/// the bound from the first serial.
#[test]
fn a_catalog_moves_to_the_row_plus_one_where_the_seconds_pass_the_bound() {
    let version = zone::ContentDigest::VERSION;
    let other = Some(digest_at(9, (7200, 1800)));
    let now = seconds();
    let first = now.wrapping_sub((1 << 31) + 1_000);
    let witness = first.wrapping_add((1 << 31) - 100_000);
    assert!(
        Serial::new(now).is_ahead_of(Serial::new(witness)),
        "the seconds lead the row"
    );
    let rows = row_with((first, witness), other, version, zone::RowState::Served);
    assert_eq!(serial_over(&rows), (witness.wrapping_add(1), true));
}
