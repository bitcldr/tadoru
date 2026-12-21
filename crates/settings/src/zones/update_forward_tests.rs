//! `[[update.forward]]` of a secondary: its refusals on every other kind and in the profiles of a
//! secondary catalog zone, the keys of a primary beside it, the read of its rules and their
//! refusals, each at its place, and the warnings of a key that it names. The refusals come first.

use std::path::PathBuf;
use tadoru_core::Revision;

use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

use super::*;

const SECONDARY_TEXT: &str =
    "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n";

/// `text` as a `zone.toml`, checked.
fn checked(text: &str) -> Result<ZoneMeta, ConfigError> {
    let raw: raw::Zone = toml::from_str(text).expect("a zone.toml that parses");
    validate_meta(&raw, Path::new(META))
}

/// The place and the words of the refusal of `text`.
fn refusal(text: &str) -> (String, String) {
    let error = checked(text).expect_err("a refusal");
    (error.setting.clone().unwrap_or_default(), error.to_string())
}

/// The rules of the secondary of `lines`, read through `overrides_of` as the read of a set and
/// `check_file` read them.
fn rules(lines: &str) -> Result<Option<zone::UpdateForward>, ConfigError> {
    let text = format!("{SECONDARY_TEXT}{lines}");
    let raw: raw::Zone = toml::from_str(&text).expect("a zone.toml that parses");
    let meta = validate_meta(&raw, Path::new(META))?;
    overrides_of(&raw, &meta, Path::new(META)).map(|overrides| overrides.update_forward().cloned())
}

/// The place of the refusal of the rules of `lines`.
fn refused_at(lines: &str) -> String {
    rules(lines)
        .expect_err("a refusal")
        .setting
        .unwrap_or_default()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for text in names {
        let key = TsigKey::new(&name(text), TsigAlgorithm::HmacSha256, &[7; 32]).unwrap();
        keys.add(key).unwrap();
    }
    keys
}

const FORWARD: &str = "[[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n";

/// Each kind that this build reads but a secondary refuses `update.forward` at its place, with the
/// words of a key of a secondary: a primary, a stub, a catalog zone, a local root and a secondary
/// catalog zone. Break: `refuse_off_secondary` refuses nothing, and a primary reads the table of
/// `forward` alone as no policy.
#[test]
fn every_other_kind_refuses_the_rules() {
    let kinds = [
        (
            "name = \"home.arpa\"\n",
            "primary",
            "Delete it, or set kind = \"secondary\"",
        ),
        (
            "name = \"home.arpa\"\nkind = \"primary\"\n",
            "primary",
            "Delete it, or set kind = \"secondary\"",
        ),
        (
            "name = \"home.arpa\"\nkind = \"stub\"\n",
            "stub",
            "Delete it, or set kind = \"secondary\"",
        ),
        (
            "name = \"catalog.invalid\"\nkind = \"catalog\"\n",
            "catalog",
            "Delete it, or set kind = \"secondary\"",
        ),
        (
            "name = \".\"\nkind = \"local_root\"\n",
            "local_root",
            "Delete it",
        ),
        (
            "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
             primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n",
            "secondary_catalog",
            "Delete it",
        ),
    ];
    for (head, kind, way_out) in kinds {
        let (place, words) = refusal(&format!("{head}{FORWARD}"));
        assert_eq!(place, "update.forward", "{kind}");
        assert!(
            words.contains(&format!(
                "is a key of a secondary zone, and this zone is {kind:?}. {way_out}"
            )),
            "{kind}: {words}"
        );
    }
    // The control: each kind reads without the rules, where its other keys read.
    assert!(checked("name = \"home.arpa\"\n").is_ok());
    assert!(checked("name = \"catalog.invalid\"\nkind = \"catalog\"\n").is_ok());
}

/// A word that is no kind keeps the refusal of `kind`, also with the rules beside it. Break: the
/// refusal of the rules for every word, before the kind is judged.
#[test]
fn a_kind_that_does_not_read_keeps_its_own_refusal() {
    let (place, words) = refusal(&format!(
        "name = \"home.arpa\"\nkind = \"bogus\"\n{FORWARD}"
    ));
    assert_eq!(place, "kind");
    assert!(words.contains("is not a kind of zone"), "{words}");
}

/// A secondary keeps the words of a key of a primary for each other part of `[update]`: `allow`
/// and `aging` beside `forward`, each at its place, and a table of neither at `update`, as before.
/// Break: `primary_place` gives no place for `allow` beside `forward`.
#[test]
fn a_secondary_refuses_the_policy_of_a_primary_beside_the_rules() {
    let allow = "[[update.allow]]\nfrom = [\"192.0.2.1\"]\nnames = [\"corp.example\"]\n\
                 types = [\"A\"]\n";
    let (place, words) = refusal(&format!("{SECONDARY_TEXT}{FORWARD}{allow}"));
    assert_eq!(place, "update.allow");
    assert!(words.contains("is a key of a primary zone"), "{words}");
    let aging = "[update.aging]\nrefresh_interval = \"7d\"\n";
    let (place, words) = refusal(&format!("{SECONDARY_TEXT}{FORWARD}{aging}"));
    assert_eq!(place, "update.aging");
    assert!(words.contains("is a key of a primary zone"), "{words}");
    for table in ["[update]\n".to_owned(), allow.to_owned()] {
        let (place, _) = refusal(&format!("{SECONDARY_TEXT}{table}"));
        assert_eq!(place, "update", "{table}");
    }
}

/// `[member]` and `[[group]]` of a secondary catalog zone refuse the rules in words of their own:
/// a member names no rule from its catalog in this build. Break: the check left out, so the words
/// of a key of a primary come at `member.update`.
#[test]
fn a_profile_of_a_secondary_catalog_zone_refuses_the_rules() {
    let head = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";
    for (table, place) in [
        (
            "[[member.update.forward]]\nfrom = [\"192.0.2.0/24\"]\n",
            "member.update.forward",
        ),
        (
            "[[group]]\nname = \"a\"\n[[group.update.forward]]\nfrom = [\"192.0.2.0/24\"]\n",
            "group[0].update.forward",
        ),
    ] {
        let (at, words) = refusal(&format!("{head}{table}"));
        assert_eq!(at, place);
        assert!(
            words.contains("a member names no rule from its catalog in this build"),
            "{words}"
        );
    }
    // The control: `update` of another shape keeps the words of a key of a primary.
    let (at, words) = refusal(&format!("{head}[member.update]\n"));
    assert_eq!(at, "member.update");
    assert!(words.contains("is a key of a primary zone"), "{words}");
}

/// The rules read in the order of the file, each with `from`, `key` or both, the names in lower
/// case, and onto the zone of the read of a set. `forward = []` holds no rule, and no table is
/// none. Break: `overrides_with` gives the zone no rule.
#[test]
fn the_rules_read_in_order_onto_the_zone() {
    let read = rules(
        "[[update.forward]]\nfrom = [\"192.0.2.0/24\"]\n\
         [[update.forward]]\nkey = [\"Admin.Example.\"]\n\
         [[update.forward]]\nfrom = [\"198.51.100.7\"]\nkey = [\"a.example\", \"b.example\"]\n",
    )
    .unwrap()
    .expect("rules");
    let shown: Vec<(Vec<String>, Vec<String>)> = read
        .rules()
        .iter()
        .map(|rule| {
            (
                rule.networks().iter().map(ToString::to_string).collect(),
                rule.keys().iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            (vec![String::from("192.0.2.0/24")], vec![]),
            (vec![], vec![String::from("admin.example.")]),
            (
                vec![String::from("198.51.100.7")],
                vec![String::from("a.example."), String::from("b.example.")]
            ),
        ]
    );
    assert_eq!(rules("").unwrap(), None);
    assert_eq!(
        rules("[update]\nforward = []\n")
            .unwrap()
            .expect("a list")
            .rules()
            .len(),
        0
    );
    // The read of a set gives the zone the same rules.
    let files = vec![(
        format!("{DIR}/corp/{META}"),
        format!("{SECONDARY_TEXT}{FORWARD}"),
    )];
    let mut parts = BTreeMap::new();
    for (path, text) in &files {
        collect(Path::new(path), text, &mut parts).expect("a file of a zone");
    }
    let id = ZoneId::new("corp").unwrap();
    let zone = one(Path::new(""), &id, &parts[&id]).expect("the secondary reads");
    let on_zone = zone.overrides().update_forward().expect("the rules");
    assert_eq!(on_zone.rules().len(), 1);
}

/// Each refusal of a rule names its place: a rule of neither, an empty `from`, an entry that does
/// not read, an empty `key`, nine keys, a name twice, a name that does not read, and a ninth rule.
/// Break: the cap of the rules taken out of `rules_of`, so nine rules read.
#[test]
fn each_refusal_of_a_rule_names_its_place() {
    assert_eq!(refused_at("[[update.forward]]\n"), "update.forward[0]");
    assert_eq!(
        refused_at(&format!("{FORWARD}[[update.forward]]\nfrom = []\n")),
        "update.forward[1].from"
    );
    assert_eq!(
        refused_at("[[update.forward]]\nfrom = [\"192.0.2.1\", \"nowhere\"]\n"),
        "update.forward[0].from[1]"
    );
    assert_eq!(
        refused_at("[[update.forward]]\nkey = []\n"),
        "update.forward[0].key"
    );
    let nine: Vec<String> = (0..9).map(|at| format!("\"k{at}.example\"")).collect();
    assert_eq!(
        refused_at(&format!(
            "[[update.forward]]\nkey = [{}]\n",
            nine.join(", ")
        )),
        "update.forward[0].key"
    );
    assert_eq!(
        refused_at("[[update.forward]]\nkey = [\"a.example\", \"A.EXAMPLE.\"]\n"),
        "update.forward[0].key[1]"
    );
    assert_eq!(
        refused_at("[[update.forward]]\nkey = [\"a..example\"]\n"),
        "update.forward[0].key[0]"
    );
    assert_eq!(refused_at(&FORWARD.repeat(9)), "update.forward");
    assert!(rules(&FORWARD.repeat(8)).is_ok(), "eight rules read");
}

/// A secondary with the rules passes the check of one file, which reads the policy of a primary
/// too. Break: `policy_of` reads the table of `forward` alone as a policy with no rule.
#[test]
fn a_secondary_with_the_rules_passes_the_check_of_its_file() {
    let path = Path::new("zones/corp/zone.toml");
    crate::check_file(path, &format!("{SECONDARY_TEXT}{FORWARD}")).expect("the file checks");
    // The control: a primary with the rules is refused there too.
    let refused = crate::check_file(path, &format!("name = \"home.arpa\"\n{FORWARD}"));
    assert_eq!(
        refused.expect_err("a primary").setting.as_deref(),
        Some("update.forward")
    );
}

/// A secondary of `corp.example` with the id `id` and the rules of `lines`.
fn forwarding(id: &str, lines: &str) -> Zone {
    let rules = rules(lines).unwrap();
    let meta = checked(SECONDARY_TEXT).unwrap();
    let ZoneKind::Secondary(read) = meta.kind() else {
        panic!("a secondary");
    };
    let notifiers = read.notifiers().cloned();
    Zone::unloaded(ZoneId::new(id).unwrap(), name(&format!("{id}.example"))).with_overrides(
        zone::Overrides::default()
            .with_notifiers(notifiers)
            .with_update_forward(rules),
    )
}

/// A key that a rule names and the set holds warns once for each zone, in words that say the
/// primary sees all such clients as one, with the `zone.toml` of the zone. A name that the set does not hold is a key of a
/// client, and warns of nothing here. Break: the filter of held keys inverted.
#[test]
fn a_held_key_of_a_rule_warns_once_for_each_zone() {
    let lines = "[[update.forward]]\nkey = [\"held.example\", \"client.example\"]\n\
                 [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"held.example\"]\n";
    let zones = Zones::new(
        vec![forwarding("corp", lines), forwarding("plain", FORWARD)],
        zone::Served::Upstream,
    )
    .unwrap();
    let said: Vec<(PathBuf, String)> = update_forward::warnings(&zones, &keys(&["held.example"]))
        .into_iter()
        .map(|(path, warning)| (path, warning.to_string()))
        .collect();
    assert_eq!(
        said,
        [(
            PathBuf::from("zones/corp/zone.toml"),
            String::from(
                "zone corp forwards the updates of key held.example under primary_key, and the \
                 primary sees them all as one client"
            )
        )]
    );
    assert!(update_forward::warnings(&zones, &keys(&[])).is_empty());
}

/// A rule of `key` alone that names a key that the set does not hold forwards nobody, so the
/// warning of a missing key names it. A rule with `from` forwards that name as a key of a client,
/// and warns of nothing. Break: the rules with `from` are read into the warning too.
#[test]
fn a_rule_of_a_missing_key_alone_warns_and_a_rule_with_from_does_not() {
    let lines = "[[update.forward]]\nkey = [\"gone.example\"]\n\
                 [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"client.example\"]\n";
    let zones = Zones::new(vec![forwarding("corp", lines)], zone::Served::Upstream).unwrap();
    let defaults = crate::zone_defaults::ZoneDefaults::default();
    let said: Vec<String> =
        crate::transfer::key_warnings(&defaults, &zones, &Default::default(), &keys(&[]))
            .into_iter()
            .map(|(_, warning)| warning.to_string())
            .collect();
    assert_eq!(
        said,
        ["zone corp names the key gone.example, which this server does not hold"]
    );
    let held = keys(&["gone.example"]);
    assert!(
        crate::transfer::key_warnings(&defaults, &zones, &Default::default(), &held).is_empty()
    );
}

/// The warning of a held key is logged at a revision, with the set of that moment. Break: the
/// call left out of `log_revision_warnings`.
#[test]
fn the_warning_of_a_held_key_is_logged_at_a_revision() {
    let zones = Zones::new(
        vec![forwarding(
            "corp",
            "[[update.forward]]\nkey = [\"held.example\"]\n",
        )],
        zone::Served::Upstream,
    )
    .unwrap();
    let snapshot = crate::Snapshot::new(
        Revision::new(2),
        crate::Node::default(),
        crate::Server::default(),
        crate::Blocking::default(),
        crate::clients::Checked::default(),
        BTreeMap::new(),
        std::sync::Arc::new(zones),
    );
    let held = keys(&["held.example"]);
    let logged = super::tests::logged(|| {
        crate::transfer::log_revision_warnings(None, &snapshot, Some(&held));
    });
    assert!(
        logged.contains("zone corp forwards the updates of key held.example under primary_key"),
        "{logged}"
    );
    let none = super::tests::logged(|| {
        crate::transfer::log_revision_warnings(None, &snapshot, Some(&keys(&[])));
    });
    assert!(!none.contains("forwards the updates"), "{none}");
}

/// The list of a revision keeps the warnings of a held key of a forward last: after those of a
/// missing key and after those that name no key, so they never push another line out of the cap.
/// Break: the held keys ahead of the warnings that name no key.
#[test]
fn the_warnings_of_a_held_key_come_last_in_the_list_of_a_revision() {
    use crate::revision_warnings::WarningCode;
    let lines = "[[update.forward]]\nkey = [\"gone.example\"]\n\
                 [[update.forward]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"held.example\"]\n";
    let rules = zone::TransferRules::new(vec![
        zone::TransferRule::new(vec![dns_proto::IpNet::parse("0.0.0.0/0").unwrap()]).unwrap(),
    ]);
    let wide = Zone::read(
        ZoneId::new("wide").unwrap(),
        name("wide.example"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap()
    .with_overrides(zone::Overrides::default().with_transfer(rules));
    let zones = Zones::new(
        vec![forwarding("corp", lines), wide],
        zone::Served::Upstream,
    )
    .unwrap();
    let snapshot = crate::Snapshot::new(
        Revision::new(2),
        crate::Node::default(),
        crate::Server::default(),
        crate::Blocking::default(),
        crate::clients::Checked::default(),
        BTreeMap::new(),
        std::sync::Arc::new(zones),
    );
    let held = keys(&["held.example"]);
    let codes: Vec<WarningCode> =
        crate::revision_warnings::revision_warnings(None, &snapshot, Some(&held))
            .into_iter()
            .map(|warning| warning.code)
            .collect();
    assert_eq!(
        codes.first(),
        Some(&WarningCode::TransferUnheldKey),
        "{codes:?}"
    );
    assert_eq!(
        codes.last(),
        Some(&WarningCode::ForwardHeldKey),
        "{codes:?}"
    );
    assert!(
        codes.contains(&WarningCode::TransferWholeFamily),
        "a warning that names no key: {codes:?}"
    );
    assert_eq!(
        codes
            .iter()
            .filter(|code| **code == WarningCode::ForwardHeldKey)
            .count(),
        1
    );
}
