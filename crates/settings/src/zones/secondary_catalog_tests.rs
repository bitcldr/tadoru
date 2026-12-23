//! The kind `secondary_catalog` in `zone.toml`: its defaults, its four keys and their bounds, the
//! settings of `[member]` and of each `[[group]]`, the keys of a secondary that it takes, the
//! refusal of its keys on every other kind, and its place in a set as a secondary.

use super::*;

const CATALOG_TEXT: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                            primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";

/// The `zone.toml` of a secondary catalog zone with `primaries` and with no `member_names`, for a
/// test of `member_names`.
const NO_NAMES: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                        primaries = [\"192.0.2.53\"]\n";

/// The text `text`, checked as a `zone.toml`.
fn checked(text: &str) -> Result<ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The smallest secondary catalog zone with these lines after it, checked. The lines go before any
/// table, so a line of a table comes last.
fn catalog(lines: &str) -> Result<ZoneMeta, ConfigError> {
    checked(&format!("{CATALOG_TEXT}{lines}"))
}

/// The kind of the secondary catalog zone of `lines`, which reads.
fn kind_of(lines: &str) -> SecondaryCatalog {
    let meta = catalog(lines).expect("a secondary catalog zone");
    let ZoneKind::SecondaryCatalog(read) = meta.kind() else {
        panic!("a secondary catalog zone read as {:?}", meta.kind());
    };
    (**read).clone()
}

/// The setting and the words of the refusal of `answer`.
fn refusal(answer: Result<ZoneMeta, ConfigError>) -> (Option<String>, String) {
    let refused = answer.expect_err("a refusal");
    (refused.setting.clone(), refused.to_string())
}

/// The parts of the files of a set, by zone.
fn parts_of<'a>(files: &'a [(String, String)]) -> BTreeMap<ZoneId, Parts<'a>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

/// The `zone.toml` of zone `id`, with `text`.
fn meta_file(id: &str, text: &str) -> (String, String) {
    (format!("{DIR}/{id}/{META}"), String::from(text))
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

/// A list of `count` TOML strings made by `each` from 0 up.
fn list(count: usize, each: impl Fn(usize) -> String) -> String {
    let items: Vec<String> = (0..count).map(|at| format!("{:?}", each(at))).collect();
    format!("[{}]", items.join(", "))
}

/// Test 1. The smallest file gives the kind with 50 members at most and no profile, and compiles
/// in a set to an unloaded zone that answers loopback alone, a `query_from` that the file does
/// not write. Break: the default of `max_members` 51, or the loopback of `overrides_of` left to a
/// catalog zone alone.
#[test]
fn a_secondary_catalog_reads_with_its_defaults() {
    let meta = catalog("").expect("a secondary catalog zone");
    assert!(!meta.has_records());
    assert!(meta.enabled());
    assert_eq!(meta.member(), None);
    let read = kind_of("");
    assert_eq!(read.max_members(), 50);
    assert_eq!(read.max_members(), DEFAULT_MAX_MEMBERS);
    assert!(read.groups().is_empty());
    assert_eq!(read.member(), &MemberSettings::default());
    assert_eq!(read.written_zonemd(), None);
    let names: Vec<String> = read
        .member_names()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(names, vec![String::from("partner.example.")]);
    let primaries: Vec<std::net::SocketAddr> = read.primaries().iter().copied().collect();
    assert_eq!(primaries, vec!["192.0.2.53:53".parse().unwrap()]);
    assert_eq!(read.notifiers().primaries(), primaries.as_slice());

    let zones = assembled(&[meta_file("partner", CATALOG_TEXT)]).expect("a set");
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == "partner")
        .expect("the secondary catalog zone is in the set");
    assert_eq!(zone.stopped(), Some(Zone::UNLOADED));
    assert_eq!(zone.held_soa(), None);
    assert_eq!(
        zone.overrides().query_from(),
        Some(catalog_zone::loopback().as_slice())
    );
    assert_eq!(zone.overrides().query_from_written(), None);
    assert_eq!(
        zone.overrides().notifiers().map(zone::Notifiers::primaries),
        Some(primaries.as_slice())
    );
    // The control: a `query_from` that the file writes is its own.
    let written = format!("{CATALOG_TEXT}query_from = [\"192.0.2.0/24\"]\n");
    let zones = assembled(&[meta_file("partner", &written)]).expect("a set");
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == "partner")
        .expect("the zone");
    let net = dns_proto::IpNet::parse("192.0.2.0/24").unwrap();
    assert_eq!(
        zone.overrides().query_from_written(),
        Some([net].as_slice())
    );
}

/// Test 2. `member_names` is required, 1 to 64 names, each a name, and each once in any case.
/// Break: the bound 64 moved to 65. The comparison of two names made exact.
#[test]
fn member_names_holds_one_to_64_names_each_once() {
    let names = |count: usize| list(count, |at| format!("n{at}.example"));
    let (setting, words) = refusal(checked(NO_NAMES));
    assert_eq!(setting.as_deref(), Some("member_names"), "{words}");
    assert!(words.contains("is missing"), "{words}");
    let cases = [
        ("[]".to_owned(), "member_names", "holds no name"),
        (names(65), "member_names", "holds 65 names"),
        (
            "[\"a.example\", \"a..b\"]".to_owned(),
            "member_names[1]",
            "\"a..b\" is not a name",
        ),
        (
            "[\"example.com\", \"Example.COM\"]".to_owned(),
            "member_names[1]",
            "twice, in any case",
        ),
    ];
    for (value, at, said) in cases {
        let (setting, words) = refusal(checked(&format!("{NO_NAMES}member_names = {value}\n")));
        assert_eq!(setting.as_deref(), Some(at), "{value}: {words}");
        assert!(words.contains(said), "{value}: {words}");
    }
    for count in [1, 64] {
        let text = format!("{NO_NAMES}member_names = {}\n", names(count));
        let ZoneKind::SecondaryCatalog(read) = checked(&text).expect("taken").kind().clone() else {
            panic!("not a secondary catalog zone");
        };
        assert_eq!(read.member_names().len(), count);
    }
}

/// Test 3. `member_names = ["."]` is taken, and a read of the zone warns of it once. A list with
/// no root warns of nothing. Break: drop the warning of the read.
#[test]
fn a_scope_of_the_root_warns() {
    let root = format!("{NO_NAMES}member_names = [\".\"]\n");
    let read = kind_of_text(&root);
    assert!(read.covers_every_name());
    let warning = "member_names holds \".\", so the catalog can make a member of every name";
    let files = [meta_file("partner", &root)];
    let logged = super::tests::logged(|| {
        assembled(&files).expect("a set");
    });
    assert_eq!(logged.matches(warning).count(), 1, "{logged}");
    let files = [meta_file("partner", CATALOG_TEXT)];
    let logged = super::tests::logged(|| {
        assembled(&files).expect("a set");
    });
    assert!(!logged.contains("member_names"), "{logged}");
    assert!(!kind_of("").covers_every_name());
}

/// The kind of the secondary catalog zone of the whole text `text`, which reads.
fn kind_of_text(text: &str) -> SecondaryCatalog {
    let meta = checked(text).expect("a secondary catalog zone");
    let ZoneKind::SecondaryCatalog(read) = meta.kind() else {
        panic!("a secondary catalog zone read as {:?}", meta.kind());
    };
    (**read).clone()
}

/// Test 4. `max_members` is 1 to 200. Break: the range `1..=201`.
#[test]
fn max_members_holds_one_to_200() {
    for refused in [0, 201] {
        let (setting, words) = refusal(catalog(&format!("max_members = {refused}\n")));
        assert_eq!(setting.as_deref(), Some("max_members"), "{words}");
        assert!(words.contains("is outside 1 to 200"), "{words}");
    }
    for taken in [1, 200] {
        assert_eq!(
            kind_of(&format!("max_members = {taken}\n")).max_members(),
            taken
        );
    }
}

/// One bad value of each setting of `[member]` and of a `[[group]]`, with the setting below its
/// place that the refusal names.
const BAD_SETTINGS: [(&str, &str); 9] = [
    ("primaries = [\"https://p.example\"]", "primaries[0]"),
    ("query_from = [\"not a net\"]", "query_from[0]"),
    ("notify = [\"not an address\"]", "notify[0]"),
    ("transfer.allow = [{ from = [] }]", "transfer.allow[0].from"),
    ("notify_from = [\"not a net\"]", "notify_from[0]"),
    ("min_refresh = 59", "min_refresh"),
    ("max_refresh = 59", "max_refresh"),
    ("min_retry = 9", "min_retry"),
    ("max_retry = 9", "max_retry"),
];

/// One good value of each setting of `[member]` and of a `[[group]]`.
const GOOD_SETTINGS: [&str; 9] = [
    "primaries = [\"192.0.2.54\", \"[2001:db8::54]:5300\"]",
    "query_from = [\"192.0.2.0/24\"]",
    "notify = [\"192.0.2.55\"]",
    "transfer.allow = [{ from = [\"192.0.2.0/24\"] }]",
    "notify_from = [\"10.0.0.0/24\"]",
    "min_refresh = 600",
    "max_refresh = 7200",
    "min_retry = 60",
    "max_retry = 600",
];

/// The text of a secondary catalog zone whose `[member]` holds `line`, or whose second profile
/// holds it where `group` is true.
fn with_setting(line: &str, group: bool) -> String {
    match group {
        false => format!("{CATALOG_TEXT}[member]\n{line}\n"),
        true => format!("{CATALOG_TEXT}[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\n{line}\n"),
    }
}

/// Test 5. Each of the nine settings of `[member]` and of `group[1]` is checked by the check of
/// its key, and the refusal names its place. A good value of each is taken. A pair out of order in
/// one table is refused at its upper key. Break: drop the place before one setting. Drop the check
/// of a pair of one table.
#[test]
fn each_member_setting_is_checked_at_its_place() {
    for (group, place) in [(false, "member"), (true, "group[1]")] {
        for (line, at) in BAD_SETTINGS {
            let (setting, words) = refusal(checked(&with_setting(line, group)));
            assert_eq!(
                setting.as_deref(),
                Some(format!("{place}.{at}").as_str()),
                "{line}: {words}"
            );
        }
        let all = GOOD_SETTINGS.join("\n");
        let read = kind_of_text(&with_setting(&all, group));
        let settings = match group {
            false => read.member().clone(),
            true => read.groups()[1].settings().clone(),
        };
        let primaries: Vec<std::net::SocketAddr> = settings
            .primaries()
            .expect("primaries")
            .iter()
            .copied()
            .collect();
        assert_eq!(
            primaries,
            vec![
                "192.0.2.54:53".parse().unwrap(),
                "[2001:db8::54]:5300".parse().unwrap()
            ]
        );
        let net = |text: &str| dns_proto::IpNet::parse(text).unwrap();
        assert_eq!(
            settings.query_from(),
            Some([net("192.0.2.0/24")].as_slice())
        );
        assert_eq!(
            settings.notify().map(|targets| targets.targets().len()),
            Some(1)
        );
        assert_eq!(
            settings.transfer().map(|rules| rules.rules().len()),
            Some(1)
        );
        assert_eq!(
            settings.notify_from(),
            Some([net("10.0.0.0/24")].as_slice())
        );
        assert_eq!(
            settings.bounds(),
            [Some(600), Some(7200), Some(60), Some(600)]
        );
        for (pair, upper) in [
            ("min_refresh = 900\nmax_refresh = 600", "max_refresh"),
            ("min_retry = 900\nmax_retry = 600", "max_retry"),
        ] {
            let (setting, words) = refusal(checked(&with_setting(pair, group)));
            assert_eq!(
                setting.as_deref(),
                Some(format!("{place}.{upper}").as_str()),
                "{pair}: {words}"
            );
            assert!(words.contains("is 600 seconds, below the"), "{words}");
        }
        // The control: a pair in order is taken.
        kind_of_text(&with_setting("min_refresh = 600\nmax_refresh = 600", group));
    }
    // An empty list of primaries has its own words.
    let (setting, words) = refusal(checked(&with_setting("primaries = []", false)));
    assert_eq!(setting.as_deref(), Some("member.primaries"), "{words}");
    assert!(words.contains("holds no address"), "{words}");
    let nine = list(9, |at| format!("192.0.2.{}", at + 1));
    let (setting, words) = refusal(checked(&with_setting(&format!("primaries = {nine}"), true)));
    assert_eq!(setting.as_deref(), Some("group[1].primaries"), "{words}");
    assert!(
        words.contains("holds 9 addresses, and a member holds 8"),
        "{words}"
    );
}

/// Test 6. Each key of `zone.toml` that a member takes from no table of its catalog is refused in
/// `[member]` and in a `[[group]]` with the words of its kind, and `name` and `take` in `[member]`.
/// A key that no table knows is refused by its parser. Break: let one key through.
#[test]
fn a_member_setting_place_refuses_the_keys_of_other_kinds() {
    let cases = [
        (
            "update = { allow = [] }",
            "update",
            "is a key of a primary zone",
        ),
        (
            "default_ttl = 300",
            "default_ttl",
            "is a key of a primary zone",
        ),
        ("ns_ttl = 300", "ns_ttl", "is a key of a primary zone"),
        ("serial = \"date\"", "serial", "is a key of a primary zone"),
        (
            "record_expiry = true",
            "record_expiry",
            "is a key of a primary zone",
        ),
        ("dnssec = \"insecure\"", "dnssec", "is a key of a stub zone"),
        (
            "rebind_protection = false",
            "rebind_protection",
            "is a key of a stub zone",
        ),
        (
            "enabled = false",
            "enabled",
            "a member turns off in its own zone.toml",
        ),
        (
            "zonemd = \"require\"",
            "zonemd",
            "a member takes zonemd from its own zone.toml",
        ),
    ];
    for (group, place) in [(false, "member"), (true, "group[1]")] {
        for (line, key, said) in cases {
            let (setting, words) = refusal(checked(&with_setting(line, group)));
            assert_eq!(
                setting.as_deref(),
                Some(format!("{place}.{key}").as_str()),
                "{line}: {words}"
            );
            assert!(words.contains(said), "{line}: {words}");
        }
    }
    for (line, key) in [("name = \"a\"", "name"), ("take = false", "take")] {
        let (setting, words) = refusal(checked(&with_setting(line, false)));
        assert_eq!(
            setting.as_deref(),
            Some(format!("member.{key}").as_str()),
            "{words}"
        );
        assert!(words.contains("is a key of a [[group]] profile"), "{words}");
    }
    for group in [false, true] {
        let text = with_setting("records = \"x\"", group);
        assert!(
            toml::from_str::<raw::Zone>(&text).is_err(),
            "{group}: an unknown key parsed"
        );
    }
}

/// Test 7. A secondary catalog zone holds 0 to 16 profiles, each with a `name` of its own: 1 to
/// 255 characters of printable ASCII, each name once, two cases two names. `take` is on unless
/// set. Break: the bound 16 moved to 17. The names compared in any case.
#[test]
fn groups_hold_zero_to_16_profiles_each_named_once() {
    let profiles = |count: usize| -> String {
        (0..count)
            .map(|at| format!("[[group]]\nname = \"g{at}\"\n"))
            .collect()
    };
    assert!(
        kind_of_text(&format!("{CATALOG_TEXT}{}", profiles(0)))
            .groups()
            .is_empty()
    );
    assert_eq!(
        kind_of_text(&format!("{CATALOG_TEXT}{}", profiles(16)))
            .groups()
            .len(),
        16
    );
    let (setting, words) = refusal(checked(&format!("{CATALOG_TEXT}{}", profiles(17))));
    assert_eq!(setting.as_deref(), Some("group"), "{words}");
    assert!(words.contains("holds 17 profiles"), "{words}");
    let long = "a".repeat(256);
    for (profile, at, said) in [
        (
            "[[group]]\nmin_refresh = 600\n",
            "group[0].name",
            "is missing",
        ),
        (
            "[[group]]\nname = \"\"\n",
            "group[0].name",
            "printable ASCII",
        ),
        (
            &format!("[[group]]\nname = \"{long}\"\n") as &str,
            "group[0].name",
            "printable ASCII",
        ),
        (
            "[[group]]\nname = \"a\\tb\"\n",
            "group[0].name",
            "printable ASCII",
        ),
        (
            "[[group]]\nname = \"a\"\n[[group]]\nname = \"a\"\n",
            "group[1].name",
            "the name of group[0] too",
        ),
    ] {
        let (setting, words) = refusal(checked(&format!("{CATALOG_TEXT}{profile}")));
        assert_eq!(setting.as_deref(), Some(at), "{profile}: {words}");
        assert!(words.contains(said), "{profile}: {words}");
    }
    let longest = "a".repeat(255);
    let read = kind_of_text(&format!(
        "{CATALOG_TEXT}[[group]]\nname = \"a\"\n[[group]]\nname = \"A\"\ntake = false\n\
         [[group]]\nname = \"{longest}\"\ntake = true\n"
    ));
    let names: Vec<&str> = read
        .groups()
        .iter()
        .map(|profile| profile.name().as_str())
        .collect();
    assert_eq!(names, vec!["a", "A", longest.as_str()]);
    let takes: Vec<bool> = read.groups().iter().map(Profile::take).collect();
    assert_eq!(takes, vec![true, false, true]);
}

/// Test 8. A secondary catalog zone takes the keys of a secondary, with their checks: `primaries`
/// required, 1 to 8, the four bounds, `notify_from`, `zonemd`, `notify` and `[[transfer.allow]]`.
/// The keys of a primary and of a stub are refused with the words of their kinds, and the four
/// keys of a member of a catalog zone with the words of a catalog. Break: skip the refusal of the
/// keys of a primary for the kind.
#[test]
fn a_secondary_catalog_takes_the_keys_of_a_secondary() {
    let head = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                member_names = [\"partner.example\"]\n";
    let nine = list(9, |at| format!("192.0.2.{}", at + 1));
    for (primaries, at, said) in [
        ("", "primaries", "is missing"),
        ("primaries = []\n", "primaries", "holds no address"),
        (
            &format!("primaries = {nine}\n") as &str,
            "primaries",
            "holds 9 addresses, and a secondary catalog zone holds 8",
        ),
    ] {
        let (setting, words) = refusal(checked(&format!("{head}{primaries}")));
        assert_eq!(setting.as_deref(), Some(at), "{primaries}: {words}");
        assert!(words.contains(said), "{primaries}: {words}");
    }
    let read = kind_of(
        "min_refresh = 600\nmax_refresh = 7200\nmin_retry = 60\nmax_retry = 600\n\
         notify_from = [\"10.0.0.0/24\"]\nzonemd = \"require\"\nnotify = [\"192.0.2.55\"]\n\
         query_from = [\"192.0.2.0/24\"]\nenabled = false\n[[transfer.allow]]\n\
         from = [\"192.0.2.0/24\"]\n",
    );
    assert_eq!(read.written_zonemd(), Some(ZonemdPolicy::Require));
    assert!(read.notifiers().from().is_some());
    let (setting, words) = refusal(catalog("min_refresh = 900\nmax_refresh = 600\n"));
    assert_eq!(setting.as_deref(), Some("max_refresh"), "{words}");
    for (line, key, said) in [
        (
            "serial = \"date\"\n",
            "serial",
            "is a key of a primary zone, and this zone is \"secondary_catalog\"",
        ),
        (
            "default_ttl = 300\n",
            "default_ttl",
            "is a key of a primary zone",
        ),
        (
            "dnssec = \"insecure\"\n",
            "dnssec",
            "is a key of a stub zone, and this zone is \"secondary_catalog\"",
        ),
        (
            "rebind_protection = true\n",
            "rebind_protection",
            "is a key of a stub zone",
        ),
        (
            "catalog = \"c\"\n",
            "catalog",
            "A catalog lists a primary or a secondary",
        ),
        (
            "catalog_groups = [\"a\"]\n",
            "catalog_groups",
            "A catalog lists a primary or a secondary",
        ),
        (
            "catalog_leaving = \"c\"\n",
            "catalog_leaving",
            "A catalog lists a primary or a secondary",
        ),
        (
            "catalog_epoch = 1\n",
            "catalog_epoch",
            "A catalog lists a primary or a secondary",
        ),
    ] {
        let (setting, words) = refusal(catalog(line));
        assert_eq!(setting.as_deref(), Some(key), "{line}: {words}");
        assert!(words.contains(said), "{line}: {words}");
    }
    let (setting, words) = refusal(catalog("[update]\nallow = []\n"));
    assert_eq!(setting.as_deref(), Some("update"), "{words}");
}

/// Test 9. The four keys of a secondary catalog zone are refused on each of the five other kinds,
/// with the kind in the words, the local root by the caller of its own check. Break: drop the
/// refusal for one kind.
#[test]
fn the_keys_of_a_secondary_catalog_are_refused_on_every_other_kind() {
    let heads = [
        ("primary", "name = \"home.arpa\"\n"),
        ("stub", "name = \"home.arpa\"\nkind = \"stub\"\n"),
        (
            "secondary",
            "name = \"home.arpa\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n",
        ),
        (
            "catalog",
            "name = \"catalog.invalid\"\nkind = \"catalog\"\n",
        ),
        ("local_root", "name = \".\"\nkind = \"local_root\"\n"),
    ];
    let keys = [
        ("member_names", "member_names = [\"partner.example\"]\n"),
        ("max_members", "max_members = 10\n"),
        ("member", "[member]\nmin_refresh = 600\n"),
        ("group", "[[group]]\nname = \"a\"\n"),
    ];
    for (kind, head) in heads {
        for (key, line) in keys {
            let (setting, words) = refusal(checked(&format!("{head}{line}")));
            assert_eq!(setting.as_deref(), Some(key), "{kind} {key}: {words}");
            assert!(
                words.contains(&format!(
                    "is a key of a secondary catalog zone, and this zone is {kind:?}"
                )),
                "{kind} {key}: {words}"
            );
            let way_out = format!("set kind = {SECONDARY_CATALOG:?}");
            assert_eq!(words.contains(&way_out), kind != "local_root", "{words}");
        }
    }
}

/// Test 10. A secondary catalog zone holds `zone.toml` alone: a `records.zone` and another master
/// file beside it are refused, naming its kind. Break: the refusal of a `records.zone` matched to
/// a secondary alone.
#[test]
fn a_secondary_catalog_holds_no_master_file() {
    let records = "$TTL 300\n@ IN SOA ns.partner.example. a.partner.example. ( 1 3600 600 \
                   604800 300 )\n@ IN NS ns.partner.example.\n";
    for (name, words) in [
        (
            RECORDS,
            "is here beside kind = \"secondary_catalog\" in zone.toml, and a secondary zone \
             copies its records from its primaries and holds no records.zone",
        ),
        (
            "more.zone",
            "is a master file, and a secondary zone copies its records from its primaries and \
             holds none",
        ),
    ] {
        let files = vec![
            meta_file("partner", CATALOG_TEXT),
            (format!("{DIR}/partner/{name}"), String::from(records)),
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

/// Test 11. A kind that this build does not know is refused, naming the six kinds. Break: leave
/// the word of the kind out of the list.
#[test]
fn the_word_list_of_kind_names_secondary_catalog() {
    let (setting, words) = refusal(checked("name = \"home.arpa\"\nkind = \"consumer\"\n"));
    assert_eq!(setting.as_deref(), Some("kind"), "{words}");
    assert!(
        words.contains(
            "\"consumer\" is not a kind of zone. The kinds are \"primary\", \"stub\", \
             \"secondary\", \"catalog\", \"local_root\" and \"secondary_catalog\""
        ),
        "{words}"
    );
}

/// Test 12. In a set, a secondary catalog zone is a secondary: `secondaries_in` gives it with its
/// primaries, its bounds and its `zonemd`, and `secondary_ids` holds it, as the barriers of a
/// journal read them. A primary beside it is neither. Break: `says_secondary` back to the word
/// `secondary` alone, or `secondaries_in` back to a secondary alone.
#[test]
fn a_secondary_catalog_is_a_secondary_of_the_set() {
    let text = format!("{CATALOG_TEXT}min_refresh = 900\nzonemd = \"require\"\n");
    let files = vec![
        meta_file("partner", &text),
        meta_file("home-arpa", "name = \"home.arpa\"\n"),
    ];
    let parts = parts_of(&files);
    let found = secondaries_in(
        Path::new(""),
        &parts,
        &crate::zone_defaults::ZoneDefaults::default(),
    )
    .expect("the secondaries");
    assert_eq!(found.len(), 1, "{found:?}");
    let zone = &found[0];
    assert_eq!(zone.id().as_str(), "partner");
    assert_eq!(zone.apex().to_string(), "catalog.partner.example.");
    let primaries: Vec<std::net::SocketAddr> = zone.primaries().iter().copied().collect();
    assert_eq!(primaries, vec!["192.0.2.53:53".parse().unwrap()]);
    assert_eq!(
        zone.bounds().min_refresh(),
        std::time::Duration::from_secs(900)
    );
    assert_eq!(zone.zonemd(), ZonemdPolicy::Require);
    assert_eq!(zone.written_zonemd(), Some(ZonemdPolicy::Require));
    let ids = secondary_ids(&parts);
    assert!(ids.contains(&ZoneId::new("partner").unwrap()), "{ids:?}");
    assert!(!ids.contains(&ZoneId::new("home-arpa").unwrap()), "{ids:?}");
    assert!(says_secondary(&text));
    assert_eq!(
        secondary_catalog::secondary_catalog_ids(&parts),
        vec![ZoneId::new("partner").unwrap()]
    );
}

/// A rule of `[member]` or of a `[[group]]` takes `key` as a rule of `zone.toml` does: the names
/// read in lower case, and a name that does not read is refused at its place. The control: the same
/// rule with a good name reads. Break: the rules of a profile read without their keys.
#[test]
fn a_rule_of_a_profile_takes_a_key() {
    for (group, place) in [(false, "member"), (true, "group[1]")] {
        let keyed = "[[member.transfer.allow]]\nfrom = [\"192.0.2.53\"]\n\n\
                     [[member.transfer.allow]]\nkey = [\"Xfr.Example\", \".\"]";
        let line = match group {
            false => keyed.to_owned(),
            true => keyed.replace("member.transfer", "group.transfer"),
        };
        let (setting, words) = refusal(checked(&with_setting(&line, group)));
        assert_eq!(
            setting.as_deref(),
            Some(format!("{place}.transfer.allow[1].key[1]").as_str()),
            "{words}"
        );
        let good = line.replace(", \".\"", "");
        let ZoneKind::SecondaryCatalog(catalog) =
            checked(&with_setting(&good, group)).unwrap().kind
        else {
            panic!("a secondary catalog zone");
        };
        let settings = match group {
            false => catalog.member().clone(),
            true => catalog.groups()[1].settings().clone(),
        };
        let rules = settings.transfer().expect("the rules of the table");
        assert_eq!(
            rules.rules()[1].keys(),
            &[dns_proto::Name::from_text("xfr.example.").unwrap()]
        );
    }
}

/// A pin of the tests, in padded standard base64 of 32 octets, quoted for TOML.
fn quoted_pin(fill: u8) -> String {
    format!("{:?}", dns_proto::KeyPin::new([fill; 32]).to_string())
}

/// A catalog whose `[member]` writes a pinned TLS list, then `lines` after it.
fn tls_catalog(lines: &str) -> String {
    format!(
        "{CATALOG_TEXT}[member]\nprimaries = [\"tls://192.0.2.70\"]\nprimary_pins = [{}]\n{lines}",
        quoted_pin(7)
    )
}

/// A table reads encrypted primaries with the pins of the table, at its place, in
/// `[member]` and in `group[1]`. A key with no `primaries` in the table, a pin beside a plain list,
/// a mix, and a pin that does not read are each refused at their place. A wrong shape of a key gets
/// the fixed words of a setting of transfers over TLS. Breaks: the pins of `[member]` given to a
/// profile; the prefix of a place dropped.
#[test]
fn a_table_reads_encrypted_primaries_and_their_pins() {
    let read = kind_of_text(&tls_catalog(&format!(
        "[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\nprimaries = [\"quic://192.0.2.71\"]\n\
         primary_pins = [{}, {}]\n",
        quoted_pin(8),
        quoted_pin(9)
    )));
    assert!(read.gives_encrypted());
    let pins = |settings: &MemberSettings| {
        settings
            .channel()
            .encrypted()
            .map(|encrypted| encrypted.pins().to_vec())
    };
    assert_eq!(
        pins(read.member()),
        Some(vec![dns_proto::KeyPin::new([7; 32])])
    );
    assert_eq!(
        read.groups()[0].settings().channel(),
        &PrimaryChannel::Plain
    );
    assert_eq!(
        pins(read.groups()[1].settings()),
        Some(vec![
            dns_proto::KeyPin::new([8; 32]),
            dns_proto::KeyPin::new([9; 32])
        ])
    );
    for (group, place) in [(false, "member"), (true, "group[1]")] {
        let table = |line: &str| match group {
            false => format!("{CATALOG_TEXT}[member]\n{line}\n"),
            true => tls_catalog(&format!(
                "[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\n{line}\n"
            )),
        };
        let cases = [
            (
                format!("primary_pins = [{}]", quoted_pin(1)),
                format!("{place}.primary_pins"),
                format!("is here without {place}.primaries"),
            ),
            (
                format!(
                    "primaries = [\"192.0.2.54\"]\nprimary_pins = [{}]",
                    quoted_pin(1)
                ),
                format!("{place}.primary_pins"),
                String::from("needs encrypted primaries"),
            ),
            (
                String::from("primaries = [\"192.0.2.54\", \"tls://192.0.2.55\"]"),
                format!("{place}.primaries"),
                String::from("mixes plain and encrypted primaries"),
            ),
            (
                String::from("primaries = [\"tls://192.0.2.55\"]\nprimary_pins = [\"AAAA\"]"),
                format!("{place}.primary_pins[0]"),
                String::from("is not a pin"),
            ),
        ];
        for (line, at, words) in cases {
            let (setting, said) = refusal(checked(&table(&line)));
            assert_eq!(setting.as_deref(), Some(at.as_str()), "{line}: {said}");
            assert!(said.contains(&words), "{line}: {said}");
        }
        for line in ["primary_pins = [1]", "primary_client_certificate = \"yes\""] {
            let text = table(&format!("primaries = [\"tls://192.0.2.55\"]\n{line}"));
            let refused = crate::check_file(Path::new("zones/catalog/zone.toml"), &text)
                .expect_err("a wrong shape");
            assert_eq!(
                refused.problem,
                crate::xot_input::WORDS,
                "{line}: {refused}"
            );
            assert!(
                refused
                    .setting
                    .as_deref()
                    .is_some_and(|setting| setting.starts_with(&format!("{place}."))),
                "{line}: {refused}"
            );
        }
    }
}

/// A table takes `primary_client_certificate` beside an encrypted list, `true` and `false`, and a
/// member that takes the list takes the flag with it. The flag shows for the identity of the
/// node from a table with no member, by the id of its catalog. On a plain list of a table the flag
/// is refused at its place, and so it is in a table that writes no list. Breaks: the flag of a
/// table refused; the flag of a table left out of the readers of the identity.
#[test]
fn a_table_takes_the_client_certificate_beside_an_encrypted_list() {
    for (lines, flag) in [
        ("primary_client_certificate = true\n", true),
        ("primary_client_certificate = false\n", false),
    ] {
        let read = kind_of_text(&tls_catalog(lines));
        let shows = read
            .member()
            .channel()
            .encrypted()
            .map(EncryptedPrimaries::shows_client_certificate);
        assert_eq!(shows, Some(flag), "{lines}");
        let files = [meta_file("catalog", &tls_catalog(lines))];
        let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
        let showing: Vec<&str> = found.showing().map(ZoneId::as_str).collect();
        assert_eq!(showing.is_empty(), !flag, "{lines}");
        assert_eq!(
            found.showing_client_certificate().map(ZoneId::as_str),
            flag.then_some("catalog")
        );
    }
    let group = "[[group]]\nname = \"a\"\nprimaries = [\"tls://192.0.2.72\"]\n\
                 primary_client_certificate = true\n";
    let files = [meta_file("catalog", &tls_catalog(group))];
    let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
    assert_eq!(
        found.showing_client_certificate().map(ZoneId::as_str),
        Some("catalog")
    );
    for (text, at, words) in [
        (
            format!(
                "{CATALOG_TEXT}[member]\nprimaries = [\"192.0.2.54\"]\n\
                 primary_client_certificate = true\n"
            ),
            "member.primary_client_certificate",
            "needs encrypted primaries",
        ),
        (
            tls_catalog("[[group]]\nname = \"b\"\nprimary_client_certificate = true\n"),
            "group[0].primary_client_certificate",
            "is here without group[0].primaries",
        ),
    ] {
        let (setting, said) = refusal(checked(&text));
        assert_eq!(setting.as_deref(), Some(at), "{text}");
        assert!(said.contains(words), "{said}");
    }
}

/// A catalog whose tables give TLS gives it to every member. A plain `[member]`, a
/// `[member]` with no list, which gives the plain list of the catalog, and a plain profile are each
/// refused at their place, with words that name the table that makes the members encrypted. The
/// controls: every list of the tables encrypted, and a profile with no list. Breaks: the rule
/// dropped; the rule that skips `[member]` with no list.
#[test]
fn a_catalog_gives_one_transport_to_its_members() {
    let tls_group = "[[group]]\nname = \"a\"\nprimaries = [\"tls://192.0.2.72\"]\n";
    let cases = [
        (
            format!("{CATALOG_TEXT}[member]\nprimaries = [\"192.0.2.54\"]\n{tls_group}"),
            "member.primaries",
            "is plain, and the members of this secondary catalog zone take TLS or QUIC, because \
             group[0].primaries is encrypted",
        ),
        (
            format!("{CATALOG_TEXT}{tls_group}"),
            "primaries",
            "is plain, and each member of no profile takes it, and the members of this secondary \
             catalog zone take TLS or QUIC, because group[0].primaries is encrypted",
        ),
        (
            tls_catalog(
                "[[group]]\nname = \"a\"\n[[group]]\nname = \"b\"\nprimaries = [\"192.0.2.9\"]\n",
            ),
            "group[1].primaries",
            "is plain, and the members of this secondary catalog zone take TLS or QUIC, because \
             member.primaries is encrypted",
        ),
    ];
    for (text, at, words) in cases {
        let (setting, said) = refusal(checked(&text));
        assert_eq!(setting.as_deref(), Some(at), "{text}");
        assert!(said.contains(words), "{said}");
    }
    let taken = kind_of_text(&tls_catalog(&format!(
        "[[group]]\nname = \"b\"\n{tls_group}"
    )));
    assert!(taken.gives_encrypted());
    assert!(!kind_of_text(CATALOG_TEXT).gives_encrypted());
}

/// Two secondary catalog zones of a node that give their members two transports are
/// refused at the later id: at its first table with an encrypted list where it gives TLS, and at
/// its `primaries` where it gives plain DNS or where its own list is the cause. A catalog that is
/// off counts. The controls: two catalogs that give TLS, and a TLS catalog beside a plain
/// secondary that no catalog made.
/// Breaks: the rule dropped; the rule that skips a catalog that is off; the rule that counts a
/// secondary of its own; the rule at another setting.
#[test]
fn every_catalog_of_a_node_gives_one_transport() {
    let plain = String::from(CATALOG_TEXT);
    let off = format!("enabled = false\n{CATALOG_TEXT}");
    let other = |text: &str| text.replace("catalog.partner.example", "other.partner.example");
    let tls = tls_catalog("");
    // A catalog whose own list is pinned TLS, with no table: its own list is the cause.
    let own = CATALOG_TEXT.replace(
        "primaries = [\"192.0.2.53\"]\n",
        &format!(
            "primaries = [\"tls://192.0.2.53\"]\nprimary_pins = [{}]\n",
            quoted_pin(5)
        ),
    );
    for (first, second, at, words) in [
        (
            plain.clone(),
            other(&tls),
            "member.primaries",
            "gives the members of this secondary catalog zone TLS or QUIC, and the secondary \
             catalog zone a gives its members plain DNS",
        ),
        (
            plain.clone(),
            other(&own),
            "primaries",
            "gives the members of this secondary catalog zone TLS or QUIC, and the secondary \
             catalog zone a gives its members plain DNS",
        ),
        (
            own.clone(),
            other(&plain),
            "primaries",
            "gives the members of this secondary catalog zone plain DNS, and the secondary \
             catalog zone a gives its members TLS or QUIC",
        ),
        (
            tls.clone(),
            other(&plain),
            "primaries",
            "gives the members of this secondary catalog zone plain DNS, and the secondary \
             catalog zone a gives its members TLS or QUIC",
        ),
        (
            off.clone(),
            other(&tls),
            "member.primaries",
            "gives the members of this secondary catalog zone TLS or QUIC",
        ),
    ] {
        let files = [meta_file("a", &first), meta_file("b", &second)];
        let refused = assembled(&files).expect_err("two transports");
        assert_eq!(
            refused.file,
            Path::new(DIR).join("b").join(META),
            "{refused}"
        );
        assert_eq!(refused.setting.as_deref(), Some(at), "{refused}");
        assert!(refused.problem.starts_with(words), "{refused}");
    }
    let both = [meta_file("a", &tls), meta_file("b", &other(&tls))];
    assembled(&both).expect("two catalogs of one transport");
    let own = meta_file(
        "corp",
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n",
    );
    assembled(&[meta_file("a", &tls), own]).expect("a plain secondary of its own");
}

/// Each layout of one catalog, one profile and one member: the catalog's own list is plain or
/// pinned TLS, and `[member]`, the profile and the member's own file each write no list, a plain
/// one or an encrypted one, with pins of their own. Each layout runs with the profile as
/// `group[0]`, and as `group[1]` behind a `group[0]` with no list. The rules of one transport take
/// 12 of the 27 with the plain own list, and 8 of the 27 with the encrypted one. Each layout that
/// is taken gives the member the whole channel of the place of its primaries in force, through
/// both readers of a set. Breaks: a member that takes the pins of another place, and the rule of
/// an encrypted catalog without its own list as a cause.
#[test]
fn the_layouts_of_one_catalog_and_one_member() {
    #[derive(Clone, Copy, PartialEq)]
    enum List {
        None,
        Plain,
        Tls,
    }
    let lists = [List::None, List::Plain, List::Tls];
    let line = |list: List, at: u8| match list {
        List::None => String::new(),
        List::Plain => format!("primaries = [\"192.0.2.{at}\"]\n"),
        List::Tls => format!(
            "primaries = [\"tls://192.0.2.{at}\"]\nprimary_pins = [{}]\n",
            quoted_pin(at)
        ),
    };
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let mut taken = 0;
    for (own_tls, head, expected) in [
        (false, String::from(CATALOG_TEXT), 12),
        (
            true,
            CATALOG_TEXT.replace(
                "primaries = [\"192.0.2.53\"]\n",
                &format!(
                    "primaries = [\"tls://192.0.2.44\"]\nprimary_pins = [{}]\n",
                    quoted_pin(44)
                ),
            ),
            8,
        ),
    ] {
        for behind in [false, true] {
            taken = 0;
            for member in lists {
                for group in lists {
                    for own in lists {
                        let spacer = match behind {
                            true => "[[group]]\nname = \"spacer\"\n",
                            false => "",
                        };
                        let catalog = format!(
                            "{head}[member]\n{}{spacer}[[group]]\nname = \"g\"\n{}",
                            line(member, 11),
                            line(group, 22)
                        );
                        let shop = format!(
                            "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                         member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n\
                         member_groups = [\"g\"]\n{}",
                            line(own, 33)
                        );
                        let files = [meta_file("catalog", &catalog), meta_file("shop", &shop)];
                        let encrypted = own_tls || member == List::Tls || group == List::Tls;
                        let r2 = match own_tls {
                            true => member != List::Plain && group != List::Plain,
                            false => !encrypted || (member == List::Tls && group != List::Plain),
                        };
                        let r3 = own == List::None || (own == List::Tls) == encrypted;
                        let read = secondaries_in(Path::new(""), &parts_of(&files), &defaults);
                        let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files));
                        let layout = format!("{catalog}{shop}");
                        if !(r2 && r3) {
                            assert!(read.is_err(), "{layout}");
                            assert!(found.is_err(), "{layout}");
                            if own_tls && !r2 {
                                let said = read.unwrap_err().to_string();
                                assert!(
                                    said.contains(
                                        "because the primaries of the catalog are encrypted"
                                    ),
                                    "{layout}: {said}"
                                );
                            }
                            continue;
                        }
                        taken += 1;
                        let place = match (own, group, member) {
                            (List::None, List::None, List::None) if own_tls => List::Tls,
                            (List::None, List::None, List::None) => List::None,
                            (List::None, List::None, member) => member,
                            (List::None, group, _) => group,
                            (own, _, _) => own,
                        };
                        let fill = match (own, group, member) {
                            (List::None, List::None, List::None) => 44,
                            (List::None, List::None, _) => 11,
                            (List::None, _, _) => 22,
                            _ => 33,
                        };
                        let zone = read
                            .unwrap_or_else(|error| panic!("{layout}: {error}"))
                            .into_iter()
                            .find(|zone| zone.id().as_str() == "shop")
                            .unwrap();
                        let found = found.unwrap_or_else(|error| panic!("{layout}: {error}"));
                        match place {
                            List::Tls => {
                                let pins = zone
                                    .channel()
                                    .encrypted()
                                    .map(|encrypted| encrypted.pins().to_vec());
                                assert_eq!(
                                    pins,
                                    Some(vec![dns_proto::KeyPin::new([fill; 32])]),
                                    "{layout}"
                                );
                                assert_eq!(
                                    found.get(zone.id()),
                                    zone.channel().encrypted(),
                                    "{layout}"
                                );
                            }
                            List::Plain | List::None => {
                                assert_eq!(zone.channel(), &PrimaryChannel::Plain, "{layout}");
                                assert!(!found.contains(zone.id()), "{layout}");
                            }
                        }
                    }
                }
            }
            assert_eq!(taken, expected, "own {own_tls}, behind {behind}");
        }
    }
    assert_eq!(taken, 8);
}

/// The encrypted lists of the tables of each catalog count in the preflight of the trust
/// store, used by a member or not: a profile with no member and no pin is the first unpinned list,
/// at its place. The control: pins in every table. Break: the tables left out of the places.
#[test]
fn an_unpinned_table_with_no_member_is_named_for_the_trust_store() {
    let text = tls_catalog(
        "[[group]]\nname = \"a\"\nprimaries = [\"tls://ns1.partner.example (192.0.2.73)\"]\n",
    );
    let files = [meta_file("catalog", &text)];
    let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
    assert_eq!(found.iter().count(), 0, "no member");
    let unpinned = found.unpinned();
    assert_eq!(
        unpinned
            .as_ref()
            .map(|(id, setting)| (id.as_str(), setting.as_str())),
        Some(("catalog", "group[0].primaries[0]"))
    );
    let pinned = text.replace(
        "(192.0.2.73)\"]\n",
        &format!("(192.0.2.73)\"]\nprimary_pins = [{}]\n", quoted_pin(5)),
    );
    let files = [meta_file("catalog", &pinned)];
    let found = encrypted_secondaries_in(Path::new(""), &parts_of(&files)).unwrap();
    assert!(found.unpinned().is_none());
}
