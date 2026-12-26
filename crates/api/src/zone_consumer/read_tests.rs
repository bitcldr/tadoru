//! A secondary catalog zone and its members in the reads: the kind and `made_by` of the list, the
//! object `catalog` of a secondary catalog zone from the report of the task, the object `member`,
//! the schema of the three forms of `catalog`, and the entries of the health report.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use dns_proto::{Name, Serial};
use serde_json::{Value, json};
use tadoru_core::Role;
use utoipa::OpenApi as _;
use zone::catalog::{
    CatalogReport, CatalogReports, CatalogState, Held, HoldReason, Label, LastSync, Moving,
    PlanDigest, Reason, Refused, SyncOutcome,
};

use crate::zone_secondary::tests::{Served, served_with};
use crate::zones::tests::{call, get};

/// The secondary catalog zone `catalog`: `[member]` with a bound and a transfer rule, and two
/// profiles, `slow` and `skip`.
pub(crate) const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n\
                       max_members = 20\n\
                       [member]\nmin_refresh = 900\nquery_from = [\"192.168.1.0/24\"]\n\
                       [[member.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n\
                       [[group]]\nname = \"slow\"\nmin_refresh = 3600\n\
                       [[group]]\nname = \"skip\"\ntake = false\n";

/// A secondary catalog zone with no member.
const EMPTY: &str = "name = \"empty.partner2.example\"\nkind = \"secondary_catalog\"\n\
                     primaries = [\"192.0.2.54\"]\nmember_names = [\"partner2.example\"]\n";

/// The produced catalog zone `cat`, and `cat-empty`, which no zone names.
const PRODUCED: &str = "name = \"cat.invalid\"\nkind = \"catalog\"\n";
const PRODUCED_EMPTY: &str = "name = \"cat-empty.invalid\"\nkind = \"catalog\"\n";

/// A member of `catalog` at `name` with the label `label`, with `lines` after its member keys.
pub(crate) fn member(name: &str, label: &str, lines: &str) -> String {
    format!(
        "name = {name:?}\nkind = \"secondary\"\nmember_of = \"catalog\"\nmember_label = \
         {label:?}\n{lines}"
    )
}

/// A server of `role` with the two secondary catalog zones, the two produced catalog zones and
/// three members of `catalog`: `shop-a` with its own primaries and `query_from`, in the produced
/// catalog `cat`; `shop-b` of the group `slow`; `shop-c` of a group that no profile names. It has
/// the ends of the catalogs, whose report the test stores in the pointer that it gives.
pub(crate) fn with_catalogs(role: Role) -> (Served, Arc<arc_swap::ArcSwap<CatalogReports>>) {
    let a = member(
        "a.partner.example",
        "aaaaaaaa",
        "primaries = [\"10.0.0.1\"]\nquery_from = [\"10.9.0.0/16\"]\ncatalog = \"cat\"\n",
    );
    let b = member(
        "b.partner.example",
        "bbbbbbbb",
        "member_groups = [\"slow\"]\n",
    );
    let c = member(
        "c.partner.example",
        "cccccccc",
        "member_groups = [\"other\"]\n",
    );
    let mut served = served_with(
        role,
        &[
            ("catalog", CATALOG),
            ("empty", EMPTY),
            ("cat", PRODUCED),
            ("cat-empty", PRODUCED_EMPTY),
            ("shop-a", &a),
            ("shop-b", &b),
            ("shop-c", &c),
        ],
    );
    let reports = Arc::<arc_swap::ArcSwap<CatalogReports>>::default();
    let (releases, _) = tokio::sync::mpsc::channel(1);
    let ends = crate::CatalogEnds::new(crate::Published::new(Arc::clone(&reports)), releases);
    served.state.secondary_refresh = served
        .state
        .secondary_refresh
        .take()
        .map(|refresh| refresh.with_catalogs(ends));
    (served, reports)
}

/// Store `report` for each `(id, report)`.
pub(crate) fn store(
    reports: &arc_swap::ArcSwap<CatalogReports>,
    entries: Vec<(&str, CatalogReport)>,
) {
    let catalogs = entries
        .into_iter()
        .map(|(id, report)| (zone::ZoneId::new(id).unwrap(), report))
        .collect();
    reports.store(Arc::new(CatalogReports { catalogs }));
}

async fn read(served: &Served, path: &str) -> Value {
    let (status, _, body) = call(&served.router(), get(path)).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A digest of the plan, of the octet `octet`.
pub(crate) fn digest(octet: u8) -> PlanDigest {
    PlanDigest::from_bytes([octet; 32])
}

/// A plan that waits for its removals, at the serial 7.
pub(crate) fn held() -> Held {
    Held::new(
        (HoldReason::Removals, Serial::new(7), digest(0xab)),
        (1, 12, 2, 20),
    )
}

/// The list names the kind of each zone, and the read and the list name the produced catalog of
/// a member in `member_of` and its secondary catalog zone in `made_by`, which are two keys. A zone
/// of no catalog has neither. Breaks: `secondaries` matched before the secondary catalog zones
/// (the kind reads `secondary`); `member_of` taken from what the zone is to its secondary catalog
/// zone (it reads `catalog`); `made_by` left out of the row.
#[tokio::test]
async fn the_list_names_the_kind_member_of_and_made_by() {
    let (served, _) = with_catalogs(Role::Viewer);
    let list = read(&served, "/api/zones").await;
    let row = |id: &str| -> Value {
        list.as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("no row {id}: {list}"))
    };
    assert_eq!(row("catalog")["kind"], "secondary_catalog");
    assert_eq!(row("empty")["kind"], "secondary_catalog");
    assert_eq!(row("shop-a")["kind"], "secondary");
    assert_eq!(row("cat")["kind"], "catalog");
    assert_eq!(row("shop-a")["member_of"], "cat");
    assert_eq!(row("shop-a")["made_by"], "catalog");
    assert_eq!(row("shop-b")["made_by"], "catalog");
    assert!(row("shop-b").get("member_of").is_none(), "{list}");
    for id in ["plain-test", "catalog", "cat"] {
        assert!(row(id).get("made_by").is_none(), "{id}: {list}");
    }
    let one = read(&served, "/api/zones/shop-a").await;
    assert_eq!(one["member_of"], "cat");
    assert_eq!(one["made_by"], "catalog");
    assert_eq!(one["catalog"], "cat", "the produced catalog of the member");
}

/// The object `catalog` of a secondary catalog zone from a report that the test stores: each field,
/// `refused` at 100 with `refused_more`, `held` with its digest in lower-case hex, `last_sync`,
/// `frees_at` with `paced` alone, `leaving_to` for the member in `leaving` alone, and the
/// settings of the catalog in the shape of a `PATCH`. Break: `leaving_to` from the first entry of
/// `leaving`, whatever its id.
#[tokio::test]
async fn the_catalog_object_reads_the_report_of_the_task() {
    let (served, reports) = with_catalogs(Role::Viewer);
    let mut report = CatalogReport::new(CatalogState::Held);
    report.reason = Some(String::from("the plan removes 12 of 20 members"));
    report.serial = Some(Serial::new(7));
    let refused: Vec<Refused> = (0..107)
        .map(|at| {
            Refused::new(
                Name::from_text(&format!("m{at}.other.example")).unwrap(),
                Label::new(format!("l{at}").as_bytes()).unwrap(),
                Reason::OutOfScope,
            )
        })
        .collect();
    report.set_refused(&refused);
    report.leaving = vec![
        Moving::new(
            zone::ZoneId::new("gone").unwrap(),
            Name::from_text("gone.partner.example").unwrap(),
            Name::from_text("other-catalog.example").unwrap(),
        ),
        Moving::new(
            zone::ZoneId::new("shop-b").unwrap(),
            Name::from_text("b.partner.example").unwrap(),
            Name::from_text("catalog2.partner.example").unwrap(),
        ),
    ];
    report.held = Some(held());
    report.last_sync = Some(LastSync {
        at: at(1_796_032_800),
        outcome: SyncOutcome::Applied,
        revision: Some(412),
        added: 1,
        removed: 0,
        changed: 2,
    });
    report.frees_at = Some(at(1_796_040_000));
    store(&reports, vec![("catalog", report)]);
    let catalog = read(&served, "/api/zones/catalog").await["catalog"].clone();
    assert_eq!(catalog["member_names"], json!(["partner.example."]));
    assert_eq!(catalog["max_members"], 20);
    assert_eq!(
        catalog["member"],
        json!({"query_from": ["192.168.1.0/24"], "transfer": {"allow": [{"from": ["10.1.0.0/16"]}]}, "min_refresh": 900})
    );
    assert_eq!(
        catalog["group"],
        json!([{"name": "slow", "take": true, "min_refresh": 3600}, {"name": "skip", "take": false}])
    );
    assert_eq!(catalog["state"], "held");
    assert_eq!(catalog["reason"], "the plan removes 12 of 20 members");
    assert_eq!(catalog["serial"], 7);
    assert_eq!(catalog["refused"].as_array().unwrap().len(), 100);
    assert_eq!(
        catalog["refused"][0],
        json!({"name": "m0.other.example.", "label": "l0", "reason": "out-of-scope"})
    );
    assert_eq!(catalog["refused_more"], 7);
    assert_eq!(
        catalog["held"],
        json!({"reason": "removals", "serial": 7, "digest": "ab".repeat(32), "adds": 1,
               "removes": 12, "changes": 2, "members": 20})
    );
    assert_eq!(
        catalog["last_sync"],
        json!({"at": 1_796_032_800, "outcome": "applied", "revision": 412, "added": 1,
               "removed": 0, "changed": 2})
    );
    assert!(
        catalog.get("frees_at").is_none(),
        "held is not paced: {catalog}"
    );
    let members = catalog["members"].as_array().unwrap();
    let zones: Vec<&str> = members
        .iter()
        .map(|m| m["zone"].as_str().unwrap())
        .collect();
    assert_eq!(zones, ["shop-a", "shop-b", "shop-c"], "by label");
    assert_eq!(
        members[1],
        json!({"zone": "shop-b", "name": "b.partner.example.", "label": "bbbbbbbb",
               "groups": ["slow"], "profile": "slow", "leaving_to": "catalog2.partner.example."})
    );
    assert_eq!(members[0]["leaving_to"], Value::Null);
    assert_eq!(members[2]["profile"], Value::Null);

    let mut paced = CatalogReport::new(CatalogState::Paced);
    paced.frees_at = Some(at(1_796_040_000));
    store(&reports, vec![("catalog", paced)]);
    let catalog = read(&served, "/api/zones/catalog").await["catalog"].clone();
    assert_eq!(catalog["frees_at"], 1_796_040_000, "{catalog}");
    assert_eq!(catalog["held"], Value::Null);
    assert!(catalog.get("refused_more").is_none(), "{catalog}");
}

/// The object `catalog` of a secondary catalog zone lists the name of each zone that the server can
/// answer itself, absolute: those that the running revision holds with `local_zones` on.
/// `local_zones = false` turns the reverse zones off and changes nothing in the list, because the
/// plan reads the same names then. No other zone carries it, a produced catalog zone included, and
/// neither does the list of the zones. Breaks: the zones of the snapshot in place of the names
/// (the list then shrinks with `local_zones`); a name left out; the field in every form of
/// `catalog`.
#[tokio::test]
async fn the_catalog_object_lists_the_zones_that_the_server_answers_itself() {
    let (served, _) = with_catalogs(Role::Viewer);
    let list = |zone: &Value| -> Vec<String> {
        serde_json::from_value(zone["catalog"]["built_in_zones"].clone()).unwrap()
    };
    let held = |served: &Served| -> Vec<String> {
        let view = served.manager.zones().zone_view().unwrap();
        let mut names: Vec<String> = view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::BuiltIn)
            .map(|zone| zone.apex().to_string())
            .collect();
        names.sort();
        names
    };
    let before = list(&read(&served, "/api/zones/catalog").await);
    let mut sorted = before.clone();
    sorted.sort();
    assert_eq!(sorted, held(&served));
    // 33 of RFC 6303, 64 of RFC 7793 and 7 special names.
    assert_eq!(before.len(), 104, "{before:?}");
    for name in [
        "localhost.",
        "home.arpa.",
        "10.in-addr.arpa.",
        "d.f.ip6.arpa.",
    ] {
        assert!(before.iter().any(|held| held == name), "{name}: {before:?}");
    }
    let zones = read(&served, "/api/zones").await.to_string();
    assert!(!zones.contains("built_in_zones"), "{zones}");
    for id in ["cat", "shop-a", "plain-test"] {
        let zone = read(&served, &format!("/api/zones/{id}")).await.to_string();
        assert!(!zone.contains("built_in_zones"), "{id}: {zone}");
    }
    served
        .manager
        .submit(
            config::Command {
                id: config::CommandId::new("local-zones-off").unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("server.toml"),
                    content: String::from("local_zones = false\n"),
                },
            },
            tadoru_core::UnixSeconds::new(1_796_000_000),
        )
        .unwrap();
    assert_eq!(held(&served).len(), 7, "the reverse zones are off");
    let after = list(&read(&served, "/api/zones/catalog").await);
    assert_eq!(after, before);
}

/// A catalog that no report names reads `pending`, with no reason, no serial and no plan, and so
/// does one whose task no longer reads its asks. Break: the report of a closed queue read as it is.
#[tokio::test]
async fn a_catalog_with_no_report_reads_pending() {
    let (served, reports) = with_catalogs(Role::Viewer);
    let catalog = read(&served, "/api/zones/catalog").await["catalog"].clone();
    assert_eq!(catalog["state"], "pending");
    for key in ["reason", "serial", "last_sync", "frees_at"] {
        assert!(catalog.get(key).is_none(), "{key}: {catalog}");
    }
    assert_eq!(catalog["held"], Value::Null);
    let mut broken = CatalogReport::new(CatalogState::Broken);
    broken.reason = Some(String::from("no version"));
    store(&reports, vec![("catalog", broken)]);
    let catalog = read(&served, "/api/zones/catalog").await["catalog"].clone();
    assert_eq!(catalog["state"], "broken");
    let mut served = served;
    served.copy_asks.close();
    let catalog = read(&served, "/api/zones/catalog").await["catalog"].clone();
    assert_eq!(catalog["state"], "pending", "{catalog}");
}

/// The object `member` of a member: its label, its groups, its profile and the member settings
/// that its own file writes. A member with no own primaries shows those of its catalog in
/// `secondary.primaries`, and its `set_here` names no `primaries`. A zone that no catalog made has
/// no `member`. Break: `profile` taken from the first of its groups (shop-c then reads `other`).
#[tokio::test]
async fn a_member_shows_what_it_is_to_its_catalog() {
    let (served, _) = with_catalogs(Role::Viewer);
    let a = read(&served, "/api/zones/shop-a").await;
    assert_eq!(
        a["member"],
        json!({"label": "aaaaaaaa", "groups": [], "profile": null,
               "set_here": ["primaries", "query_from"]})
    );
    let b = read(&served, "/api/zones/shop-b").await;
    assert_eq!(b["member"]["profile"], "slow");
    assert_eq!(b["member"]["set_here"], json!([]));
    assert_eq!(b["secondary"]["primaries"], json!(["192.0.2.53:53"]), "{b}");
    assert_eq!(b["secondary"]["bounds"]["min_refresh"], 3600, "the profile");
    let c = read(&served, "/api/zones/shop-c").await;
    assert_eq!(c["member"]["profile"], Value::Null);
    assert_eq!(c["member"]["groups"], json!(["other"]));
    assert_eq!(c["secondary"]["bounds"]["min_refresh"], 900, "[member]");
    let plain = read(&served, "/api/zones/plain-test").await;
    assert!(plain.get("member").is_none(), "{plain}");
}

/// Whether `value` matches the schema `schema` of `document`: its type, its required keys and its
/// closed keys, through `$ref`, `oneOf`, `anyOf` and `allOf`. A small checker for the forms of
/// `catalog` and the answers of a release, with no crate of its own.
pub(super) fn matches(document: &Value, schema: &Value, value: &Value) -> bool {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let name = reference.trim_start_matches("#/components/schemas/");
        return matches(document, &document["components"]["schemas"][name], value);
    }
    if let Some(any) = schema.get("oneOf").and_then(Value::as_array) {
        return any
            .iter()
            .filter(|form| matches(document, form, value))
            .count()
            == 1;
    }
    if let Some(any) = schema.get("anyOf").and_then(Value::as_array) {
        return any.iter().any(|form| matches(document, form, value));
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        return all.iter().all(|part| matches(document, part, value));
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("string") => value.is_string(),
        Some("object") => {
            let Some(object) = value.as_object() else {
                return false;
            };
            let properties = schema["properties"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            let required = schema["required"].as_array().cloned().unwrap_or_default();
            let closed = schema.get("additionalProperties") == Some(&Value::Bool(false));
            required
                .iter()
                .all(|key| object.contains_key(key.as_str().unwrap_or_default()))
                && (!closed || object.keys().all(|key| properties.contains_key(key)))
        }
        _ => true,
    }
}

/// The five forms of `catalog` that a read gives each match exactly one form of the schema of
/// `CatalogField` in the document: an empty produced catalog, a produced catalog with a member,
/// an empty secondary catalog zone, one with members and a plan, and the string of a member.
/// Break: the produced form left open, so an empty secondary catalog zone matches it too.
#[tokio::test]
async fn each_form_of_catalog_matches_one_form_of_the_schema() {
    let (served, reports) = with_catalogs(Role::Viewer);
    let mut report = CatalogReport::new(CatalogState::Held);
    report.held = Some(held());
    store(&reports, vec![("catalog", report)]);
    let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
    let field = document["components"]["schemas"]["CatalogField"].clone();
    assert!(field.get("oneOf").is_some(), "{field}");
    for id in ["cat-empty", "cat", "empty", "catalog", "shop-a"] {
        let value = read(&served, &format!("/api/zones/{id}")).await["catalog"].clone();
        assert!(!value.is_null(), "{id}");
        let forms = field["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|form| matches(&document, form, &value))
            .count();
        assert_eq!(forms, 1, "{id}: {value}");
    }
}

/// The health report names each secondary catalog zone whose last plan asks for a look, with the
/// fixed words of its state and no text of the report, to an admin, a viewer and a caller with no
/// credential on the socket. A catalog that is valid, off, unloaded, expired, stopped or pending
/// has no entry, and neither has a report of a catalog that the snapshot does not hold. Breaks:
/// the reason of the report copied into the entry; `valid` given an entry.
#[tokio::test]
async fn health_names_each_catalog_that_asks_for_a_look_in_fixed_words() {
    let hostile =
        "secret.example. at 192.0.2.7 lists refused.example. </script><b>x</b> zones/catalog";
    let report = |state: CatalogState| {
        let mut report = CatalogReport::new(state);
        report.reason = Some(String::from(hostile));
        report
    };
    for role in [Role::Admin, Role::Viewer] {
        let (served, reports) = with_catalogs(role);
        let mut held_report = report(CatalogState::Held);
        held_report.held = Some(held());
        store(
            &reports,
            vec![
                ("catalog", held_report),
                ("empty", report(CatalogState::Broken)),
                ("gone", report(CatalogState::Failed)),
            ],
        );
        let socket = Request::builder()
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        for (caller, request) in [("credential", get("/api/health")), ("socket", socket)] {
            let (status, _, body) = call(&served.router(), request).await;
            assert_eq!(status, StatusCode::OK, "{role:?} {caller}: {body}");
            for part in ["secret.example", "192.0.2.7", "refused.example", "script"] {
                assert!(!body.contains(part), "{role:?} {caller}: {part} in {body}");
            }
            let health: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                health["catalogs"],
                json!([
                    {"zone": "catalog", "state": "held",
                     "words": "a plan of the catalog zone waits for the operator. Read the zone, and release the plan or change the catalog",
                     "held": {"reason": "removals", "adds": 1, "removes": 12, "changes": 2, "members": 20}},
                    {"zone": "empty", "state": "broken",
                     "words": "the copy of the catalog zone is not a valid catalog, so its members stay as they are. Read the zone for the reason"}
                ]),
                "{role:?} {caller}"
            );
        }
    }
    let (served, reports) = with_catalogs(Role::Viewer);
    let mut paced = report(CatalogState::Paced);
    paced.frees_at = Some(at(1_796_040_000));
    store(
        &reports,
        vec![
            ("catalog", paced),
            ("empty", report(CatalogState::OverLimit)),
        ],
    );
    let health = read(&served, "/api/health").await;
    assert_eq!(
        health["catalogs"],
        json!([
            {"zone": "catalog", "state": "paced",
             "words": "the catalog zone waits for a daily bound of its syncs", "frees_at": 1_796_040_000},
            {"zone": "empty", "state": "over-limit",
             "words": "the catalog zone lists more members than it can take, so its members stay as they are"}
        ])
    );
    store(&reports, vec![("catalog", report(CatalogState::Paced))]);
    let health = read(&served, "/api/health").await;
    assert_eq!(
        health["catalogs"][0]["words"],
        crate::zone_consumer::PACED_UNKNOWN
    );
    assert!(health["catalogs"][0].get("frees_at").is_none());
    for state in [
        CatalogState::Valid,
        CatalogState::Off,
        CatalogState::Unloaded,
        CatalogState::Expired,
        CatalogState::Stopped,
    ] {
        store(&reports, vec![("catalog", report(state))]);
        let health = read(&served, "/api/health").await;
        assert!(health.get("catalogs").is_none(), "{state:?}: {health}");
    }
}
