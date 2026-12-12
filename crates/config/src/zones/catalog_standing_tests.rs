//! The standing that the plan of a secondary catalog zone reads of a set: the label of a member,
//! the role of each zone, the scope of a catalog, a plan through the files of a set, and the
//! refusal of a stub or a forward inside a member.

use dns_proto::Name;
use zone::catalog::{
    Budget, Catalog, CatalogPlan, GroupValue, Inputs, Label, MembersDigest, Role, Standing,
};

use super::*;

/// The secondary catalog zone `catalog` at catalog.partner.example.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n";

/// A member of `catalog` at shop.partner.example.
const MEMBER: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                      member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn group(text: &str) -> GroupValue {
    GroupValue::new(text.as_bytes()).unwrap()
}

/// The text `text`, checked as a `zone.toml`.
fn checked(text: &str) -> Result<ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The `zone.toml` of each zone of `files`, each an id and a text.
fn files_of(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(id, text)| (format!("{DIR}/{id}/{META}"), String::from(*text)))
        .collect()
}

fn parts_of(files: &[(String, String)]) -> BTreeMap<ZoneId, Parts<'_>> {
    let mut parts = BTreeMap::new();
    for (path, text) in files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    parts
}

fn standing_of(files: &[(&str, &str)], zones: &zone::Zones) -> CatalogStanding {
    let files = files_of(files);
    catalog_standing_in(Path::new(""), &parts_of(&files), &Default::default(), zones).unwrap()
}

/// The forwards of a `server.toml` of `suffixes`.
fn forwards(suffixes: &[&str]) -> tadoru_core::Forwards {
    let text: String = suffixes
        .iter()
        .map(|suffix| format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.0.2.53\"]\n"))
        .collect();
    let raw: raw::Server = toml::from_str(&text).expect("valid TOML");
    let server = crate::server::Server::validate(raw, Path::new(crate::server::FILE));
    server.expect("a server.toml").forwards().clone()
}

/// Break: read `member_label` as one fixed label.
#[test]
fn member_label_is_kept_as_its_octets_in_lower_case() {
    let label = |text: &str| {
        let meta = checked(&MEMBER.replace(
            "member_label = \"xcagvnti\"",
            &format!("member_label = '{text}'"),
        ));
        let ZoneKind::Secondary(secondary) = meta.unwrap().kind().clone() else {
            panic!("a member reads as a secondary");
        };
        secondary.member.expect("the member keys").label().clone()
    };
    assert_eq!(label(r"A\.b"), Label::new(b"a.b").unwrap());
    // The control: another label reads as another label.
    assert_ne!(label(r"a\.c"), label(r"A\.b"));
}

/// Break: read a member as `Role::Zone`.
#[test]
fn each_zone_of_a_set_has_its_role() {
    let files = [
        ("primary", "name = \"primary.example\"\n"),
        (
            "stub",
            "name = \"lab.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n",
        ),
        ("built", "name = \"catalog.invalid\"\nkind = \"catalog\"\n"),
        (
            "plain",
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n",
        ),
        ("on", MEMBER),
        (
            "off",
            "name = \"off.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
                 member_label = \"m2\"\nmember_groups = [\"g\"]\nenabled = false\n",
        ),
        ("catalog", CATALOG),
        ("root", "name = \".\"\nkind = \"local_root\"\n"),
    ];
    let standing = standing_of(&files, &zone::Zones::default());
    let roles: Vec<(String, String, Role)> = standing
        .standing()
        .zones()
        .iter()
        .map(|zone| {
            (
                zone.id().to_string(),
                zone.apex().to_string(),
                zone.role().clone(),
            )
        })
        .collect();
    let member = |label: &[u8], groups: Vec<GroupValue>| Role::Member {
        catalog: id("catalog"),
        label: Label::new(label).unwrap(),
        groups,
    };
    let expected = [
        ("built", "catalog.invalid.", Role::Zone),
        ("catalog", "catalog.partner.example.", Role::Zone),
        (
            "off",
            "off.partner.example.",
            member(b"m2", vec![group("g")]),
        ),
        (
            "on",
            "shop.partner.example.",
            member(b"xcagvnti", Vec::new()),
        ),
        ("plain", "corp.example.", Role::Zone),
        ("primary", "primary.example.", Role::Zone),
        ("root", ".", Role::LocalRoot),
        ("stub", "lab.example.", Role::Stub),
    ];
    let expected: Vec<(String, String, Role)> = expected
        .into_iter()
        .map(|(id, apex, role)| (String::from(id), String::from(apex), role))
        .collect();
    assert_eq!(roles, expected);
    assert!(standing.standing().dnames().is_empty());
    // The control: a zone of the set with a DNAME gives its owner, beside a zone with none.
    let text = "$TTL 60\n@ IN SOA ns hostmaster 1 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n\
                old IN DNAME new.example.\n";
    let dname = zone::Zone::read(id("primary"), name("primary.example"), text).unwrap();
    let plain = text.replace("old IN DNAME new.example.\n", "");
    let other = zone::Zone::read(id("plain"), name("corp.example"), &plain).unwrap();
    let zones = zone::Zones::new(vec![dname, other], zone::Served::Upstream).unwrap();
    let standing = standing_of(&files, &zones);
    let owners: Vec<String> = standing
        .standing()
        .dnames()
        .iter()
        .map(|(zone, owner)| format!("{zone} {owner}"))
        .collect();
    assert_eq!(owners, ["primary old.primary.example."]);
}

/// Break: sort the profiles of the scope.
#[test]
fn the_scope_of_a_secondary_catalog_is_its_file() {
    let text = format!(
        "{}member_names = [\"partner.example\", \"Other.Example\"]\nmax_members = 7\n\
         [[group]]\nname = \"b\"\ntake = false\n[[group]]\nname = \"a\"\n",
        CATALOG.replace("member_names = [\"partner.example\"]\n", "")
    );
    let standing = standing_of(&[("catalog", &text)], &zone::Zones::default());
    let scope = standing
        .scope(&id("catalog"))
        .expect("the scope of the catalog");
    assert_eq!(scope.apex(), &name("catalog.partner.example"));
    assert_eq!(
        scope.member_names(),
        [name("partner.example"), name("other.example")]
    );
    assert_eq!(scope.max_members(), 7);
    let profiles: Vec<(GroupValue, bool)> = scope
        .profiles()
        .iter()
        .map(|profile| (profile.name().clone(), profile.take()))
        .collect();
    assert_eq!(profiles, [(group("b"), false), (group("a"), true)]);
    // The control: a catalog with no `[[group]]` has no profile, and `max_members` its default.
    let standing = standing_of(&[("catalog", CATALOG)], &zone::Zones::default());
    let scope = &standing.scopes()[0];
    assert!(scope.profiles().is_empty());
    assert_eq!(scope.max_members(), 50);
}

/// The catalog zone at catalog.partner.example that `body` writes below its SOA, NS and version.
fn catalog_zone(body: &str) -> Catalog {
    let text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. 7 3600 600 2419200 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\n{body}"
    );
    let zone = zone::Zone::read(id("catalog"), name("catalog.partner.example"), &text).unwrap();
    Catalog::read(&zone).unwrap()
}

/// The plan of `catalog` against the set of `files`, with a witness of 50,000 free rows.
fn plan(files: &[(String, String)], catalog: &Catalog) -> CatalogPlan {
    let parts = parts_of(files);
    let standing = catalog_standing_in(
        Path::new(""),
        &parts,
        &Default::default(),
        &zone::Zones::default(),
    );
    let standing = standing.unwrap();
    let witnessed = |_: &Name<'_>| false;
    let inputs = Inputs {
        scope: standing.scope(&id("catalog")).expect("the scope"),
        catalog,
        standing: standing.standing(),
        others: &[],
        budget: Budget::new(&witnessed, 0, 50_000),
        last_sync: None,
    };
    CatalogPlan::of(&inputs)
}

/// The digest of the members of `catalog` in `standing`.
fn members_digest(standing: &Standing) -> MembersDigest {
    MembersDigest::of(
        standing
            .zones()
            .iter()
            .filter_map(|zone| match zone.role() {
                Role::Member { label, .. } => Some((zone.id(), zone.apex(), label)),
                Role::Zone | Role::Stub | Role::LocalRoot => None,
            }),
    )
}

/// The `zone.toml` of each add of `plan`, as a sync writes it, by the `Display` of its name and
/// its label in literal strings of TOML.
fn written(plan: &CatalogPlan) -> Vec<(String, String)> {
    let planned = plan.planned().expect("a plan that applies");
    planned
        .add()
        .iter()
        .map(|add| {
            let groups: Vec<String> = add
                .groups()
                .iter()
                .map(|value| format!("{:?}", value.as_str()))
                .collect();
            let text = format!(
                "name = '{}'\nkind = \"secondary\"\nmember_of = \"catalog\"\nmember_label = '{}'\n\
                 member_groups = [{}]\n",
                add.name().to_string().trim_end_matches('.'),
                add.label(),
                groups.join(", ")
            );
            (format!("{DIR}/{}/{META}", add.id()), text)
        })
        .collect()
}

/// Break: keep the case of the name of the catalog in `NewMember`.
#[test]
fn a_plan_written_as_files_and_read_again_plans_nothing() {
    let scope = CATALOG.replace(
        "member_names = [\"partner.example\"]\n",
        "member_names = [\"com\", \"lab.example\"]\n[[group]]\nname = \"g\"\n",
    );
    let catalog = catalog_zone(
        "l\\.x.zones IN PTR Example.COM.\nm.zones IN PTR a\\.b.lab.example.\ngroup.m.zones IN TXT \"g\"\n",
    );
    let mut files = files_of(&[("catalog", &scope)]);
    let first = plan(&files, &catalog);
    let adds = written(&first);
    assert_eq!(adds.len(), 2, "{first:?}");
    assert!(
        adds[0].1.starts_with("name = 'example.com'\n"),
        "{}",
        adds[0].1
    );
    assert!(
        adds[1].1.starts_with("name = 'a\\.b.lab.example'\n"),
        "{}",
        adds[1].1
    );
    assert!(
        adds[0].1.contains("member_label = 'l\\.x'\n"),
        "{}",
        adds[0].1
    );
    files.extend(adds);
    let again = plan(&files, &catalog);
    assert!(
        again
            .planned()
            .is_some_and(zone::catalog::Planned::is_empty),
        "{again:?}"
    );
    // The digest of the members reads no case of a name.
    let parts = parts_of(&files);
    let none = zone::Zones::default();
    let digest = members_digest(
        catalog_standing_in(Path::new(""), &parts, &Default::default(), &none)
            .unwrap()
            .standing(),
    );
    let upper: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| {
            (
                path.clone(),
                text.replace("name = 'example.com'", "name = 'EXAMPLE.Com'"),
            )
        })
        .collect();
    let parts = parts_of(&upper);
    let standing = catalog_standing_in(Path::new(""), &parts, &Default::default(), &none).unwrap();
    assert_eq!(members_digest(standing.standing()), digest);
    // The control: a hand edit of one `member_label` is written back.
    let edited: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| {
            (
                path.clone(),
                text.replace("member_label = 'l\\.x'", "member_label = 'other'"),
            )
        })
        .collect();
    let back = plan(&edited, &catalog);
    let planned = back.planned().expect("a plan");
    assert!(
        planned.add().is_empty() && planned.remove().is_empty(),
        "{back:?}"
    );
    assert_eq!(planned.change()[0].label(), Label::new(b"l.x").as_ref());
}

/// Break: store every group of the catalog.
#[test]
fn a_group_that_no_profile_names_changes_nothing() {
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
                  member_label = \"m\"\nmember_groups = [\"a\"]\n";
    let with = |profiles: &str| {
        let scope = format!("{CATALOG}{profiles}");
        files_of(&[("catalog", &scope), (id_of_shop().as_str(), member)])
    };
    let catalog = catalog_zone(
        "m.zones IN PTR shop.partner.example.\ngroup.m.zones IN TXT \"a\"\ngroup.m.zones IN TXT \"z\"\n",
    );
    let plan_of = plan(&with("[[group]]\nname = \"a\"\n"), &catalog);
    assert!(
        plan_of
            .planned()
            .is_some_and(zone::catalog::Planned::is_empty),
        "{plan_of:?}"
    );
    // The control: a profile that names the new group makes a change.
    let plan_of = plan(
        &with("[[group]]\nname = \"a\"\n[[group]]\nname = \"z\"\n"),
        &catalog,
    );
    let planned = plan_of.planned().expect("a plan");
    assert_eq!(planned.change()[0].groups(), [group("a"), group("z")]);
}

/// The id of the member shop.partner.example at the label `m`.
fn id_of_shop() -> ZoneId {
    zone::catalog::member_id(&name("shop.partner.example"), &Label::new(b"m").unwrap())
}

/// The refusal of `stubs_in` over `files` with `forwards`.
fn refusal(
    files: &[(&str, &str)],
    forwards: &tadoru_core::Forwards,
) -> Option<(String, String, String)> {
    let files = files_of(files);
    let refused = stubs_in(Path::new(""), &parts_of(&files), Some(forwards)).err()?;
    let path = refused.file.display().to_string();
    Some((
        path,
        refused.setting.clone().unwrap_or_default(),
        refused.to_string(),
    ))
}

/// Break: skip the check of a stub against the members, or give other words for the way out.
#[test]
fn a_stub_in_a_member_is_refused() {
    let none = tadoru_core::Forwards::default();
    let off = MEMBER.replace(
        "kind = \"secondary\"\n",
        "kind = \"secondary\"\nenabled = false\n",
    );
    for member in [MEMBER, off.as_str()] {
        let stub =
            "name = \"lab.shop.partner.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
        let files = [("catalog", CATALOG), ("shop", member), ("lab", stub)];
        let (path, setting, words) = refusal(&files, &none).expect("a refusal");
        assert_eq!(
            (path.as_str(), setting.as_str()),
            (format!("{DIR}/lab/{META}").as_str(), "name")
        );
        assert!(
            words.contains("the zone shop, a member of the secondary catalog zone catalog"),
            "{words}"
        );
        assert!(
            words.contains(
                "Remove the member at its producer, or delete its catalog, then add the stub"
            ),
            "{words}"
        );
    }
    // The control: a stub beside the member reads.
    let stub = "name = \"lab.partner.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";
    assert_eq!(
        refusal(
            &[("catalog", CATALOG), ("shop", MEMBER), ("lab", stub)],
            &none
        ),
        None
    );
}

/// Break: refuse a forward strictly below a member alone.
#[test]
fn a_forward_at_or_in_a_member_is_refused() {
    let files = [("catalog", CATALOG), ("shop", MEMBER)];
    for suffix in ["shop.partner.example", "x.Shop.partner.example"] {
        let (path, setting, words) =
            refusal(&files, &forwards(&["other.example", suffix])).expect(suffix);
        assert_eq!(
            (path.as_str(), setting.as_str()),
            (crate::server::FILE, "forward[1].suffix")
        );
        assert!(
            words.contains(
                "a forward for it is a second answer. Remove the member at its \
                            producer, or delete its catalog, then add the forward"
            ),
            "{words}"
        );
    }
    // The control: a forward beside the member, and one above it, which the zone answers below.
    assert_eq!(
        refusal(&files, &forwards(&["partner2.example", "example"])),
        None
    );
}

/// The `zone.toml` of the member, turned off.
fn member_off() -> String {
    MEMBER.replace(
        "kind = \"secondary\"\n",
        "kind = \"secondary\"\nenabled = false\n",
    )
}

/// A `server.toml` with one forward at `suffix`.
fn forward_at(suffix: &str) -> String {
    format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n")
}

/// The files of a set: `server.toml`, the catalog, the member turned off, and the zones `extra`,
/// each an id and its `zone.toml`.
fn set_of(server: &str, member: &str, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut files = vec![
        (String::from("node.toml"), String::new()),
        (String::from("server.toml"), String::from(server)),
        (format!("{DIR}/catalog/{META}"), String::from(CATALOG)),
        (format!("{DIR}/shop/{META}"), String::from(member)),
    ];
    for (id, text) in extra {
        files.push((format!("{DIR}/{id}/{META}"), String::from(*text)));
    }
    files
}

fn as_pairs(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect()
}

/// A stub inside the member.
const STUB: &str =
    "name = \"lab.shop.partner.example\"\nkind = \"stub\"\nprimaries = [\"192.0.2.9\"]\n";

/// The check of a set refuses a stub and a forward inside an off member, and a generation of the
/// history keeps both, which a build from before the refusal took. Break: run the check of the
/// members for a generation of the history too, or pass no forward at the check of a set.
#[test]
fn the_check_of_a_set_refuses_a_stub_or_a_forward_in_a_member_and_the_history_keeps_it() {
    let root = Path::new("/staged");
    let off = member_off();
    let with_stub = set_of("", &off, &[("lab", STUB)]);
    let with_forward = set_of(&forward_at("x.shop.partner.example"), &off, &[]);
    let refused = crate::check_set(root, &as_pairs(&with_stub)).expect_err("a stub in a member");
    assert_eq!(
        (refused.file.clone(), refused.setting.as_deref()),
        (root.join(DIR).join("lab").join(META), Some("name")),
        "{refused}"
    );
    let refused =
        crate::check_set(root, &as_pairs(&with_forward)).expect_err("a forward in a member");
    assert_eq!(
        (refused.file.clone(), refused.setting.as_deref()),
        (root.join(crate::server::FILE), Some("forward[0].suffix")),
        "{refused}"
    );
    for files in [&with_stub, &with_forward] {
        crate::check_set_of_history(root, &as_pairs(files)).expect("a generation of the history");
    }
    // The control: a forward beside the member is no refusal of the forward. The check of a set
    // that a restore makes active then refuses the kind of the catalog, which this build does not
    // serve yet.
    let beside = set_of(&forward_at("partner2.example"), &off, &[]);
    let refused = crate::check_set(root, &as_pairs(&beside)).expect_err("the kind of the catalog");
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
}

/// A command submitted at `now` that writes `payload`, from the API.
fn submitted(
    manager: &crate::ConfigManager,
    name: &str,
    payload: crate::Payload,
    now: i64,
) -> Result<crate::Applied, crate::CommandError> {
    let command = crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: tadoru_core::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        revision: None,
        payload,
    };
    manager.submit(command, now)
}

/// The write path of a revision refuses a `[[forward]]` inside a member, naming
/// `forward[0].suffix`, and takes one beside it. Break: pass no forward at the judge of a revision.
#[test]
fn a_revision_with_a_forward_in_a_member_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| crate::roots::Decided {
        path: dir.path().join(name),
        source: crate::roots::Source::Flag,
    };
    let roots = crate::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots)
        .unwrap()
        .with_secondary_catalogs();
    let create = |id: &str, content: &str| crate::Payload::CreateFile {
        path: Path::new(DIR).join(id).join(META),
        content: String::from(content),
    };
    submitted(
        &manager,
        "set",
        crate::Payload::Batch(vec![create("catalog", CATALOG), create("shop", MEMBER)]),
        100,
    )
    .expect("a catalog and its member");
    let forward = |suffix: &str| crate::Payload::ReplaceFile {
        path: std::path::PathBuf::from(crate::server::FILE),
        content: forward_at(suffix),
    };
    let refused = submitted(&manager, "in", forward("x.shop.partner.example"), 200)
        .expect_err("a forward in a member");
    let said = refused.to_string();
    assert!(said.contains("forward[0].suffix"), "{said}");
    assert!(
        said.contains("a member of the secondary catalog zone catalog"),
        "{said}"
    );
    // The control: a forward beside the member lands.
    submitted(&manager, "beside", forward("partner2.example"), 300).expect("a forward beside it");
}
