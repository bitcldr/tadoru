//! The member keys of a secondary (`member_of`, `member_label` and `member_groups`): each key and
//! its bounds, their refusal on every other kind, the check that `member_of` names a secondary
//! catalog zone of the set, and the order in which a member takes each setting from its own file,
//! its first profile, `[member]`, the primaries of its catalog and `[zones]`.

use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::zone_defaults::ZoneDefaults;

/// The smallest secondary catalog zone, at the id `catalog`, whose primary is 10.0.0.4.
const CATALOG_TEXT: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                            primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n";

/// The smallest member of the secondary catalog zone `catalog`, with no primaries of its own.
const MEMBER_TEXT: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                           member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";

/// A plain secondary, with no member key.
const SECONDARY_TEXT: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";

/// The text `text`, checked as a `zone.toml`.
fn checked(text: &str) -> Result<ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The member keys of the member with `lines` after [`MEMBER_TEXT`], checked alone.
fn member(lines: &str) -> Result<ConsumerMember, ConfigError> {
    let meta = checked(&format!("{MEMBER_TEXT}{lines}"))?;
    let ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a member read as {:?}", meta.kind());
    };
    Ok(secondary.member.clone().expect("the member keys"))
}

/// The setting and the words of the refusal of `answer`.
fn refusal<T: std::fmt::Debug>(answer: Result<T, ConfigError>) -> (Option<String>, String) {
    let refused = answer.expect_err("a refusal");
    (refused.setting.clone(), refused.to_string())
}

/// The `zone.toml` of zone `id`, with `text`.
fn meta_file(id: &str, text: &str) -> (String, String) {
    (format!("{DIR}/{id}/{META}"), String::from(text))
}

/// The parts of the files of a set, by zone.
fn parts_of<'a>(files: &'a [(String, String)]) -> BTreeMap<ZoneId, Parts<'a>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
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

/// The set of the catalog `catalog` with `catalog_lines` after [`CATALOG_TEXT`], and the member
/// `shop` with `member_lines` after [`MEMBER_TEXT`].
fn pair(catalog_lines: &str, member_lines: &str) -> Vec<(String, String)> {
    vec![
        meta_file("catalog", &format!("{CATALOG_TEXT}{catalog_lines}")),
        meta_file("shop", &format!("{MEMBER_TEXT}{member_lines}")),
    ]
}

/// The secondary `id` of the set of `files`, as the refresh task reads it, with `[zones]` of
/// `zones`.
fn listed(files: &[(String, String)], zones: &ZoneDefaults, id: &str) -> SecondaryZone {
    try_listed(files, zones)
        .expect("the secondaries")
        .into_iter()
        .find(|secondary| secondary.id().as_str() == id)
        .expect("the secondary is listed")
}

/// The secondaries of the set of `files`, with `[zones]` of `zones`.
fn try_listed(
    files: &[(String, String)],
    zones: &ZoneDefaults,
) -> Result<Vec<SecondaryZone>, ConfigError> {
    secondaries_in(Path::new(""), &parts_of(files), zones)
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

/// The zone `id` that the set of `files` compiles.
fn compiled(files: &[(String, String)], id: &str) -> Zone {
    assembled(files)
        .expect("a set")
        .iter()
        .find(|zone| zone.id().as_str() == id)
        .expect("the zone is in the set")
        .clone()
}

/// The two files of the primary `home-arpa` at `home.arpa`.
fn primary_files() -> Vec<(String, String)> {
    vec![
        meta_file("home-arpa", "name = \"home.arpa\"\n"),
        (
            format!("{DIR}/home-arpa/{RECORDS}"),
            String::from(
                "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.home.arpa.\nns IN A 192.0.2.2\n",
            ),
        ),
    ]
}

/// The primaries of `zone`'s notifiers, as text.
fn notifier_primaries(zone: &Zone) -> Vec<String> {
    zone.overrides()
        .notifiers()
        .expect("the notifiers of a secondary")
        .primaries()
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Test 18. `member_of` names a zone by its id, and needs `member_label`. `member_label` is one
/// label of 1 to 63 octets, read as written in the text form of a master file and read in lower
/// case, and `member_groups` 0 to 8 groups, each once. Each needs `member_of`. Break: each bound
/// moved by one, the lower case dropped, or a dot added before the read of the label, which then
/// takes `abc\` as `abc.`.
#[test]
fn the_member_keys_of_a_secondary_and_their_bounds() {
    let read = member("").expect("a member");
    assert_eq!(read.catalog().as_str(), "catalog");
    assert!(read.groups().is_empty());
    // `member_of` alone, and each key without it.
    let only = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n";
    let (setting, words) = refusal(checked(only));
    assert_eq!(setting.as_deref(), Some("member_label"), "{words}");
    assert!(words.contains("is missing"), "{words}");
    for (key, line) in [
        ("member_label", "member_label = \"xcagvnti\"\n"),
        ("member_groups", "member_groups = [\"a\"]\n"),
    ] {
        let (setting, words) = refusal(checked(&format!("{SECONDARY_TEXT}{line}")));
        assert_eq!(setting.as_deref(), Some(key), "{words}");
        assert!(words.contains("is here without member_of"), "{words}");
    }
    let bad_id = MEMBER_TEXT.replace("member_of = \"catalog\"", "member_of = \"Bad_Id\"");
    let (setting, words) = refusal(checked(&bad_id));
    assert_eq!(setting.as_deref(), Some("member_of"), "{words}");
    assert!(words.contains("is not the id of a zone"), "{words}");
    // The label, each as TOML writes it in a literal string, which holds no escape of TOML: the
    // file with it reads, and its octets are those of the check of the label.
    let label = |text: &str| {
        let lines = MEMBER_TEXT.replace(
            "member_label = \"xcagvnti\"",
            &format!("member_label = '{text}'"),
        );
        checked(&lines)?;
        consumer_member::label_of(text, Path::new(META))
    };
    let sixty_three = "a".repeat(63);
    for (text, octets) in [
        (sixty_three.as_str(), sixty_three.as_bytes().to_vec()),
        (r"a\.b", b"a.b".to_vec()),
        ("XCAGVNTI", b"xcagvnti".to_vec()),
        (r"abc\\", br"abc\".to_vec()),
        (r"\097bc", b"abc".to_vec()),
        (r"abc\.", b"abc.".to_vec()),
    ] {
        assert_eq!(label(text).expect(text), octets, "{text}");
    }
    let sixty_four = "a".repeat(64);
    for text in [
        "a.b",
        sixty_four.as_str(),
        "",
        r"abc\",
        "abc.",
        r"abc\\.",
        ".",
    ] {
        let (setting, words) = refusal(label(text));
        assert_eq!(setting.as_deref(), Some("member_label"), "{text}: {words}");
        assert!(words.contains("one label of a name"), "{text}: {words}");
    }
    // The groups.
    let groups = |count: usize| {
        let items: Vec<String> = (0..count).map(|at| format!("\"g{at}\"")).collect();
        format!("member_groups = [{}]\n", items.join(", "))
    };
    assert_eq!(member(&groups(8)).expect("8 groups").groups().len(), 8);
    for (lines, words) in [
        (groups(9), "at most 8 groups"),
        (String::from("member_groups = [\"a\", \"a\"]\n"), "twice"),
        (
            String::from("member_groups = [\"a\\tb\"]\n"),
            "printable ASCII",
        ),
    ] {
        let (setting, said) = refusal(member(&lines));
        assert_eq!(setting.as_deref(), Some("member_groups"), "{said}");
        assert!(said.contains(words), "{said}");
    }
    let two = member("member_groups = [\"b\", \"a\"]\n").expect("two groups");
    let names: Vec<&str> = two
        .groups()
        .iter()
        .map(zone::catalog::GroupValue::as_str)
        .collect();
    assert_eq!(names, ["b", "a"]);
}

/// Test 19. The three member keys are refused on every other kind, a secondary catalog zone and a
/// local root included, naming the kind. Break: the refusal dropped for one kind.
#[test]
fn the_member_keys_are_refused_on_every_other_kind() {
    let heads = [
        ("primary", String::from("name = \"home.arpa\"\n")),
        (
            "stub",
            String::from("name = \"home.arpa\"\nkind = \"stub\"\n"),
        ),
        (
            "catalog",
            String::from("name = \"catalog.invalid\"\nkind = \"catalog\"\n"),
        ),
        ("secondary_catalog", String::from(CATALOG_TEXT)),
        (
            "local_root",
            String::from("name = \".\"\nkind = \"local_root\"\n"),
        ),
    ];
    let keys = [
        ("member_of", "member_of = \"catalog\"\n"),
        ("member_label", "member_label = \"xcagvnti\"\n"),
        ("member_groups", "member_groups = [\"a\"]\n"),
    ];
    for (kind, head) in &heads {
        for (key, line) in keys {
            let (setting, words) = refusal(checked(&format!("{head}{line}")));
            assert_eq!(setting.as_deref(), Some(key), "{kind} {key}: {words}");
            assert!(
                words.contains(&format!(
                    "is a key that a secondary catalog zone writes in each member that it makes, \
                     a zone of kind \"secondary\", and this zone is {kind:?}"
                )),
                "{kind} {key}: {words}"
            );
        }
    }
}

/// Test 20. `member_of` names a secondary catalog zone of the set: the id of no zone and the id of
/// a primary are refused at the member's `member_of`, each in its words, and the same for a member
/// that is off. The id of a secondary catalog zone is taken. Break: the check skipped for a member
/// that is off, or the two cases told apart wrongly.
#[test]
fn member_of_names_a_secondary_catalog_of_the_set() {
    let zones = ZoneDefaults::default();
    let primary = primary_files();
    for enabled in ["", "enabled = false\n"] {
        for (of, words) in [
            ("gone", "and this configuration holds no zone of that id"),
            ("home-arpa", "a zone that is not a secondary catalog zone"),
        ] {
            let text = MEMBER_TEXT.replace("\"catalog\"", &format!("{of:?}"));
            let mut files = vec![meta_file("catalog", CATALOG_TEXT)];
            files.extend(primary.iter().cloned());
            files.push(meta_file("shop", &format!("{text}{enabled}")));
            for refused in [
                try_listed(&files, &zones).expect_err("the secondaries"),
                assembled(&files).expect_err("a set"),
            ] {
                assert_eq!(refused.file, PathBuf::from("zones/shop/zone.toml"));
                assert_eq!(refused.setting.as_deref(), Some("member_of"), "{refused}");
                assert!(
                    refused.to_string().contains(words),
                    "{enabled}{of}: {refused}"
                );
                assert!(
                    refused.to_string().contains("kind = \"secondary_catalog\""),
                    "{refused}"
                );
            }
        }
        let files = pair("", enabled);
        assert_eq!(
            listed(&files, &zones, "shop").primaries().iter().count(),
            1,
            "{enabled}"
        );
        assert!(assembled(&files).is_ok(), "{enabled}");
    }
}

/// Test 20a. The check of the set that a restore makes active refuses a member whose catalog the
/// set does not hold, at the member's `member_of`, with the words of an id of no zone. The set
/// reaches the read of its secondaries before the read of its zones, so this runs the check of
/// that read. The control: the same set with its catalog passes the check of the member, and is
/// refused by the switch alone, at the `kind` of the catalog. Break: the check of `member_of` kept
/// in the read of the zones alone, so the refusal names another place.
#[test]
fn a_restore_refuses_a_member_whose_catalog_is_gone() {
    let root = Path::new("/staged");
    let member = "zones/shop/zone.toml";
    let files = [
        ("node.toml", ""),
        ("server.toml", ""),
        (member, MEMBER_TEXT),
    ];
    let refused = crate::check_set_of_running(root, &files).expect_err("a member alone");
    assert_eq!(refused.file, root.join(member));
    assert_eq!(refused.setting.as_deref(), Some("member_of"), "{refused}");
    assert!(
        refused
            .to_string()
            .contains("and this configuration holds no zone of that id"),
        "{refused}"
    );
    let catalog = "zones/catalog/zone.toml";
    let files = [
        ("node.toml", ""),
        ("server.toml", ""),
        (catalog, CATALOG_TEXT),
        (member, MEMBER_TEXT),
    ];
    let refused = crate::check_set_of_running(root, &files).expect_err("the switch");
    assert_eq!(refused.file, root.join(catalog));
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
}

/// The eight ways that a member's own file, its profile and `[member]` of its catalog write a
/// setting or not, each with the place whose value is in force: 1 the own file, 2 the profile, 3
/// `[member]`, and 4 the place after them. Written out by hand, so a row checks the order rather
/// than a copy of it.
const ROWS: [(bool, bool, bool, usize); 8] = [
    (true, true, true, 1),
    (true, true, false, 1),
    (true, false, true, 1),
    (true, false, false, 1),
    (false, true, true, 2),
    (false, true, false, 2),
    (false, false, true, 3),
    (false, false, false, 4),
];

/// The set of a member whose groups name the profile `a`, where its own file writes `own`, the
/// profile `profile` and `[member]` `member`, each that line where the row says so.
fn row_files(
    (own, profile, member): (bool, bool, bool),
    (own_line, profile_line, member_line): (&str, &str, &str),
) -> Vec<(String, String)> {
    let pick = |on: bool, line: &str| if on { line.to_owned() } else { String::new() };
    let catalog = format!(
        "[member]\n{}[[group]]\nname = \"a\"\n{}",
        pick(member, member_line),
        pick(profile, profile_line)
    );
    let member = format!("member_groups = [\"a\"]\n{}", pick(own, own_line));
    pair(&catalog, &member)
}

/// Test 21. Each of the eight ways of the own file, the profile and `[member]` gives the primaries
/// of the first place that writes them, and else those of the catalog, both in the list of the
/// refresh task and in the notifiers of the compiled zone. Break: the profile and `[member]`
/// swapped, or the primaries of the catalog dropped.
#[test]
fn each_step_of_the_order_of_primaries() {
    let zones = ZoneDefaults::default();
    let lines = (
        "primaries = [\"10.0.0.1\"]\n",
        "primaries = [\"10.0.0.2\"]\n",
        "primaries = [\"10.0.0.3\"]\n",
    );
    for (own, profile, member, place) in ROWS {
        let files = row_files((own, profile, member), lines);
        let want = format!("10.0.0.{place}:53");
        let primaries: Vec<String> = listed(&files, &zones, "shop")
            .primaries()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            primaries,
            std::slice::from_ref(&want),
            "{own} {profile} {member}"
        );
        assert_eq!(
            notifier_primaries(&compiled(&files, "shop")),
            [want],
            "{own} {profile} {member}"
        );
    }
}

/// One setting of the order: the line of the own file, of the profile and of `[member]`, the
/// `[zones]` of the fifth step, and the reader of the value in force, as text, `None` where the
/// zone leaves it to `[zones]` at the query.
struct Setting {
    name: &'static str,
    lines: (&'static str, &'static str, &'static str),
    zones: &'static str,
    read: fn(&SecondaryZone, &Zone) -> Option<String>,
}

/// The first value of `list`, as text.
fn first<T: ToString>(list: Option<&[T]>) -> Option<String> {
    list.and_then(<[T]>::first).map(ToString::to_string)
}

/// Test 22. Each of the eight ways of the own file, the profile and `[member]` gives the value of
/// the first place that writes it, and else that of `[zones]`, for `query_from`, `notify`,
/// `transfer`, `notify_from` and `min_refresh`. A `query_from` of the catalog is not one that the
/// member's file writes. Break: the profile and `[member]` swapped, or a `query_from` of the
/// catalog left as written, which the read of `query_from_written` shows.
#[test]
fn each_step_of_the_order_of_a_setting() {
    let settings = [
        Setting {
            name: "query_from",
            lines: (
                "query_from = [\"10.1.0.0/16\"]\n",
                "query_from = [\"10.2.0.0/16\"]\n",
                "query_from = [\"10.3.0.0/16\"]\n",
            ),
            zones: "query_from = [\"10.4.0.0/16\"]\n",
            read: |_, zone| first(zone.overrides().query_from()),
        },
        Setting {
            name: "notify",
            lines: (
                "notify = [\"192.0.2.1\"]\n",
                "notify = [\"192.0.2.2\"]\n",
                "notify = [\"192.0.2.3\"]\n",
            ),
            zones: "notify = [\"192.0.2.4\"]\n",
            read: |_, zone| first(zone.overrides().notify().map(zone::NotifyTargets::targets)),
        },
        Setting {
            name: "transfer",
            lines: (
                "[[transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n",
                "[[group.transfer.allow]]\nfrom = [\"10.2.0.0/16\"]\n",
                "[[member.transfer.allow]]\nfrom = [\"10.3.0.0/16\"]\n",
            ),
            zones: "",
            read: |_, zone| {
                let rules = zone.overrides().transfer()?;
                first(rules.rules().first().map(zone::TransferRule::networks))
            },
        },
        Setting {
            name: "notify_from",
            lines: (
                "notify_from = [\"10.1.0.0/24\"]\n",
                "notify_from = [\"10.2.0.0/24\"]\n",
                "notify_from = [\"10.3.0.0/24\"]\n",
            ),
            zones: "notify_from = [\"10.4.0.0/24\"]\n",
            read: |_, zone| first(zone.overrides().notifiers().and_then(zone::Notifiers::from)),
        },
        Setting {
            name: "min_refresh",
            lines: (
                "min_refresh = 400\n",
                "min_refresh = 500\n",
                "min_refresh = 600\n",
            ),
            zones: "min_refresh = 700\n",
            read: |listed, _| Some(listed.bounds().min_refresh().as_secs().to_string()),
        },
    ];
    for setting in settings {
        let zones = defaults(setting.zones);
        for (own, profile, member, place) in ROWS {
            let files = row_files((own, profile, member), setting.lines);
            let zone = compiled(&files, "shop");
            let found = (setting.read)(&listed(&files, &zones, "shop"), &zone);
            let want = match (setting.name, place) {
                ("query_from", 4) | ("notify", 4) | ("transfer", 4) | ("notify_from", 4) => None,
                ("query_from" | "transfer", at) => Some(format!("10.{at}.0.0/16")),
                ("notify", at) => Some(format!("192.0.2.{at}:53")),
                ("notify_from", at) => Some(format!("10.{at}.0.0/24")),
                (_, at) => Some(format!("{}", 300 + 100 * at)),
            };
            assert_eq!(found, want, "{} {own} {profile} {member}", setting.name);
            if setting.name == "query_from" {
                let written = zone.overrides().query_from_written().is_some();
                assert_eq!(written, own, "{own} {profile} {member}");
            }
        }
    }
}

/// Test 23. The first profile in the order of the catalog's file decides, whatever the order of
/// `member_groups`. A member whose groups name no profile takes `[member]`, and a group that no
/// profile names refuses nothing. A profile with `take = false` still gives its settings. Break:
/// the profile chosen by the order of `member_groups`, or a group of no profile refused.
#[test]
fn the_first_profile_of_the_file_decides() {
    let zones = ZoneDefaults::default();
    let catalog = "[member]\nmin_refresh = 900\n[[group]]\nname = \"a\"\nmin_refresh = 600\n\
                   [[group]]\nname = \"b\"\ntake = false\nmin_refresh = 700\n";
    let bound = |groups: &str| {
        let files = pair(catalog, &format!("member_groups = {groups}\n"));
        listed(&files, &zones, "shop").bounds().min_refresh()
    };
    assert_eq!(bound("[\"b\", \"a\"]"), Duration::from_secs(600));
    assert_eq!(bound("[\"b\"]"), Duration::from_secs(700));
    assert_eq!(bound("[\"c\"]"), Duration::from_secs(900));
    assert_eq!(bound("[\"c\", \"a\"]"), Duration::from_secs(600));
    assert_eq!(bound("[]"), Duration::from_secs(900));
}

/// Test 24. A key replaces the key of a later place whole: an own `query_from` of one network
/// under a `[member]` of two gives the one alone. Break: the lists merged.
#[test]
fn a_key_replaces_a_later_place_whole() {
    let files = pair(
        "[member]\nquery_from = [\"10.1.0.0/16\", \"10.2.0.0/16\"]\n",
        "query_from = [\"10.3.0.0/16\"]\n",
    );
    let zone = compiled(&files, "shop");
    let nets: Vec<String> = zone
        .overrides()
        .query_from()
        .expect("a query_from")
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(nets, ["10.3.0.0/16"]);
}

/// The file, the setting and the words of the refusal of the bounds of `shop` in the set of
/// `files`, with `[zones]` of `zones`.
fn bounds_refusal(files: &[(String, String)], zones: &ZoneDefaults) -> (PathBuf, String, String) {
    let refused = try_listed(files, zones).expect_err("a pair out of order");
    (
        refused.file.clone(),
        refused.setting.clone().unwrap_or_default(),
        refused.problem,
    )
}

/// Test 25. A pair of bounds made across places is judged once, on the values in force, and its
/// refusal names one place: the member's own `zone.toml` where it writes a key of the pair, the
/// upper key first, and else the catalog's, at the table of the upper key in force, or else of
/// the lower. A pair that one table writes reversed is refused at that table whatever another
/// place writes. Break: a check for each place (the control then fails), the catalog named before
/// the own file (the first two cases fail), or the check of one table dropped (the last case
/// passes).
#[test]
fn a_pair_out_of_order_names_its_place() {
    let none = ZoneDefaults::default();
    let own = PathBuf::from("zones/shop/zone.toml");
    let catalog = PathBuf::from("zones/catalog/zone.toml");
    let groups = "member_groups = [\"a\"]\n";
    let group = |line: &str| format!("[[group]]\nname = \"a\"\n{line}");
    // The upper key in the own file, the lower in the profile.
    let files = pair(
        &group("min_refresh = 600\n"),
        &format!("{groups}max_refresh = 200\n"),
    );
    let (file, setting, words) = bounds_refusal(&files, &none);
    assert_eq!(
        (file, setting.as_str()),
        (own.clone(), "max_refresh"),
        "{words}"
    );
    assert!(
        words.contains(
            "is 200 seconds, below the min_refresh of 600 seconds in force from \
             group[0].min_refresh of the secondary catalog zone catalog"
        ),
        "{words}"
    );
    // The lower key in the own file, the upper in `[member]`.
    let files = pair("[member]\nmax_refresh = 300\n", "min_refresh = 600\n");
    let (file, setting, words) = bounds_refusal(&files, &none);
    assert_eq!(
        (file, setting.as_str()),
        (own.clone(), "min_refresh"),
        "{words}"
    );
    assert!(
        words.contains("is 600 seconds, above the max_refresh of 300"),
        "{words}"
    );
    // Neither in the own file: the upper key of the catalog.
    let across = format!(
        "[member]\nmax_refresh = 300\n{}",
        group("min_refresh = 600\n")
    );
    let (file, setting, words) = bounds_refusal(&pair(&across, groups), &none);
    assert_eq!(
        (file, setting.as_str()),
        (catalog.clone(), "member.max_refresh"),
        "{words}"
    );
    // The upper key from `[zones]`, which is never named.
    let zones = defaults("max_refresh = 3600\n");
    let files = pair("[member]\nmin_refresh = 7200\n", "");
    let (file, setting, words) = bounds_refusal(&files, &zones);
    assert_eq!(
        (file, setting.as_str()),
        (catalog.clone(), "member.min_refresh"),
        "{words}"
    );
    assert!(words.contains("from [zones] of server.toml"), "{words}");
    // The control: the third case with an own `max_refresh` above both.
    let files = pair(&across, &format!("{groups}max_refresh = 900\n"));
    let found = listed(&files, &none, "shop");
    assert_eq!(found.bounds().max_refresh(), Duration::from_secs(900));
    assert_eq!(found.bounds().min_refresh(), Duration::from_secs(600));
    // One table reversed is refused at that table, whatever another place writes.
    let refused = checked(&format!(
        "{MEMBER_TEXT}min_refresh = 600\nmax_refresh = 300\n"
    ))
    .expect_err("the own file reversed");
    assert_eq!(refused.setting.as_deref(), Some("max_refresh"), "{refused}");
    let files = pair(
        "[member]\nmax_refresh = 900\n",
        "min_refresh = 600\nmax_refresh = 300\n",
    );
    let (file, setting, _) = bounds_refusal(&files, &none);
    assert_eq!((file, setting.as_str()), (own, "max_refresh"));
    let files = pair("[member]\nmin_refresh = 600\nmax_refresh = 300\n", "");
    let (file, setting, _) = bounds_refusal(&files, &none);
    assert_eq!((file, setting.as_str()), (catalog, "member.max_refresh"));
    // The control: an own pair in order.
    let files = pair("", "min_refresh = 300\nmax_refresh = 600\n");
    assert_eq!(
        listed(&files, &none, "shop").bounds().max_refresh(),
        Duration::from_secs(600)
    );
}

/// Test 26. A member with no primaries in its own file, its profile or `[member]` takes those of
/// its catalog. The control: a plain secondary with no `member_of` and no primaries is refused.
/// Break: the primaries of the catalog dropped, or a plain secondary let through with none.
#[test]
fn a_member_with_no_primaries_anywhere_takes_those_of_its_catalog() {
    let files = pair("", "");
    let found = listed(&files, &ZoneDefaults::default(), "shop");
    let primaries: Vec<String> = found.primaries().iter().map(ToString::to_string).collect();
    assert_eq!(primaries, ["10.0.0.4:53"]);
    assert_eq!(
        notifier_primaries(&compiled(&files, "shop")),
        ["10.0.0.4:53"]
    );
    let plain = "name = \"corp.example\"\nkind = \"secondary\"\n";
    let (setting, words) = refusal(checked(plain));
    assert_eq!(setting.as_deref(), Some("primaries"), "{words}");
    assert!(words.contains("is missing"), "{words}");
}

/// Test 28. `tadoru config validate` of the folder of a member with no primaries of its own passes:
/// the check of one zone knows no catalog, and the set is not checked. Break: a member refused
/// where its file writes no primaries.
#[test]
fn a_member_reads_alone() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(DIR).join("shop");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join(META), MEMBER_TEXT).unwrap();
    check_one(&directory).expect("a member alone");
    let meta = checked(MEMBER_TEXT).expect("a member");
    let ZoneKind::Secondary(read) = meta.kind() else {
        panic!("not a secondary");
    };
    assert_eq!(read.primaries(), None);
    assert_eq!(read.notifiers(), None);
}

/// Test 29. A secondary that names a catalog zone of this server is listed in the build of that
/// catalog zone, read back with its records, beside a primary. Break: the read of a secondary
/// gives no member keys, so the catalog lists the primary alone.
#[test]
fn a_secondary_joins_a_produced_catalog() {
    let mut files = vec![
        meta_file(
            "catalog",
            "name = \"catalog.invalid\"\nkind = \"catalog\"\n",
        ),
        meta_file(
            "corp",
            &format!("{SECONDARY_TEXT}catalog = \"catalog\"\ncatalog_groups = [\"g\"]\n"),
        ),
    ];
    files.extend(primary_files());
    files[2].1.push_str("catalog = \"catalog\"\n");
    let zones = assembled(&files).expect("a set");
    let zone = zones
        .iter()
        .find(|zone| zone.id().as_str() == "catalog")
        .expect("the catalog zone");
    let catalog = zone::catalog::Catalog::read(zone).expect("a catalog");
    let mut listed: Vec<(String, Vec<String>)> = catalog
        .members()
        .iter()
        .map(|member| {
            (
                member.zone().to_string(),
                member.groups().iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            (String::from("corp.example."), vec![String::from("g")]),
            (String::from("home.arpa."), Vec::new()),
        ]
    );
    let corp = zones
        .iter()
        .find(|zone| zone.id().as_str() == "corp")
        .expect("the secondary");
    assert_eq!(
        corp.overrides()
            .member()
            .map(|member| member.catalog().as_str()),
        Some("catalog")
    );
}
